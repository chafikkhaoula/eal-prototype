"""SQLite outbox: durable enqueue acknowledgement is not ledger commitment."""
import json
from pathlib import Path
import sqlite3
import time
from app.core.config import settings

def _insert(db, receipt):
    payload = json.dumps(receipt,sort_keys=True,separators=(",",":"),allow_nan=False)
    old = db.execute("SELECT payload FROM outbox WHERE id=?",(receipt["id"],)).fetchone()
    if old:
        if old["payload"] != payload: raise ValueError("Receipt id already bound to different queued content")
        return
    db.execute("INSERT INTO outbox(id,payload,status) VALUES(?,?,'pending')",(receipt["id"],payload))

def _initialize(path, timeout):
    db = sqlite3.connect(path,timeout=timeout,isolation_level=None);db.row_factory = sqlite3.Row
    try:
        # Switching journal mode can return SQLITE_BUSY without waiting for the
        # connection busy timeout. Avoid the switch for an established WAL file.
        if db.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
                raise sqlite3.OperationalError("Durable outbox requires WAL journal mode")
        db.execute("PRAGMA synchronous=FULL")
        db.executescript("""CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY,payload TEXT NOT NULL,status TEXT NOT NULL,
                            attempts INTEGER NOT NULL DEFAULT 0,error TEXT,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
                            CREATE TABLE IF NOT EXISTS migrations(name TEXT PRIMARY KEY);""")
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM migrations WHERE name='json-v1'").fetchone():
            old = Path(settings.RECEIPT_QUEUE_PATH)
            rows = json.loads(old.read_text()) if old.exists() else []
            if not isinstance(rows,list): raise ValueError("Legacy queue must contain a list")
            for row in rows: _insert(db,row)
            db.execute("INSERT INTO migrations VALUES('json-v1')")
        db.execute("COMMIT")
        db.execute("PRAGMA busy_timeout=15000")
    except BaseException:
        if db.in_transaction: db.execute("ROLLBACK")
        db.close();raise
    return db

def _connect():
    path = Path(settings.RECEIPT_QUEUE_PATH+".sqlite3");path.parent.mkdir(parents=True,exist_ok=True)
    deadline = time.monotonic()+15
    while True:
        try:
            return _initialize(path,max(.001,deadline-time.monotonic()))
        except sqlite3.OperationalError as error:
            code = getattr(error,"sqlite_errorcode",0) & 0xff
            remaining = deadline-time.monotonic()
            if code not in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED) or remaining <= 0:
                raise
            # Only idempotent connection/schema/migration initialization is
            # retried. This path never sends a receipt or repeats a Fabric call.
            time.sleep(min(.01,remaining))

def enqueue_receipt(receipt):
    db = _connect()
    try:
        db.execute("BEGIN IMMEDIATE");_insert(db,receipt)
        state = db.execute("SELECT status FROM outbox WHERE id=?",(receipt["id"],)).fetchone()[0]
        length = db.execute("SELECT count(*) FROM outbox WHERE status!='committed'").fetchone()[0]
        db.execute("COMMIT")
        return {"queued":state != "committed","status":state,"receiptId":receipt["id"],"queueLength":length}
    except BaseException:
        if db.in_transaction: db.execute("ROLLBACK")
        raise
    finally: db.close()

def load_queue():
    db = _connect()
    try: return [json.loads(r[0]) for r in db.execute("SELECT payload FROM outbox WHERE status!='committed' ORDER BY rowid")]
    finally: db.close()

def receipt_status(receipt_id):
    db = _connect()
    try:
        row = db.execute("SELECT * FROM outbox WHERE id=?",(receipt_id,)).fetchone()
        if not row: return None
        return {"receiptId":row["id"],"status":row["status"],"attempts":row["attempts"],"error":row["error"],
                "patientPseudoId":json.loads(row["payload"])["patientPseudoId"],"updatedAt":row["updated_at"]}
    finally: db.close()

def flush_queue(writer, lookup=None):
    from app.clients.fabric import receipt_content_matches
    db = _connect();written,failed = [],[]
    try:
        rows = list(db.execute("SELECT id,payload,status FROM outbox WHERE status!='committed' ORDER BY rowid"))
        for row in rows:
            payload = json.loads(row["payload"])
            if row["status"] == "pending":
                claimed = db.execute("UPDATE outbox SET status='in_flight',attempts=attempts+1,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'",(row["id"],)).rowcount
                if not claimed: continue
                try: writer(payload)
                except Exception: pass  # A transport failure does not establish commit outcome.
            try:
                stored = lookup(row["id"]) if lookup else None
                matched = receipt_content_matches(stored,payload)
                message = None if matched else "Commit not established; reconciliation required"
            except Exception:
                matched,message = False,"Ledger query unavailable; reconciliation required"
            state = "committed" if matched else "unknown"
            db.execute("UPDATE outbox SET status=?,error=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status!='committed'",(state,message,row["id"]))
            if matched: written.append(row["id"])
            else: failed.append({"receiptId":row["id"],"status":state,"error":message})
        remaining = db.execute("SELECT count(*) FROM outbox WHERE status!='committed'").fetchone()[0]
        return {"attempted":len(rows),"writtenCount":len(written),"failedCount":len(failed),"remainingCount":remaining,"writtenReceiptIds":written,"failures":failed}
    finally: db.close()
