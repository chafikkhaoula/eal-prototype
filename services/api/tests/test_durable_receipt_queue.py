from concurrent.futures import ThreadPoolExecutor
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from app.core.config import settings
from app.services import receipt_queue as queue

def exit_during_write(path):
    settings.RECEIPT_QUEUE_PATH = path
    queue.flush_queue(lambda _:os._exit(7),lambda _:None)

def enqueue_from_process(path, prefix, row, ready):
    settings.RECEIPT_QUEUE_PATH = path
    if not ready.wait(10): raise RuntimeError("Start signal unavailable")
    for number in range(20): queue.enqueue_receipt({**row,"id":prefix+str(number)})

class DurableQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory();self.old = settings.RECEIPT_QUEUE_PATH
        settings.RECEIPT_QUEUE_PATH = str(Path(self.temp.name)/"queue.json")
    def tearDown(self):
        settings.RECEIPT_QUEUE_PATH = self.old;self.temp.cleanup()
    def receipt(self,rid="r-1"):
        return {"id":rid,"receiptType":"PublishReceipt","patientPseudoId":"p-1","eventType":"PUBLISH","bundleCID":"cid", "fileCID":"",
                "decision":"","requestOrg":"","resourceType":"Observation","purpose":"treatment","policyVersion":"0",
                "profileVersion":"profile","validationPassed":True,"txTimestamp":"2026-11-10T12:00:00Z","validFrom":None,"validUntil":None}
    def committed(self,row):
        return {**{k:v for k,v in row.items() if k != "receiptType"},"docType":row["receiptType"],"txId":"a"*64,"validFrom":"","validUntil":""}
    def test_concurrent_enqueues_survive_connection_reopen(self):
        with ThreadPoolExecutor(max_workers=12) as pool: list(pool.map(lambda i:queue.enqueue_receipt(self.receipt(str(i))),range(80)))
        self.assertEqual(len(queue.load_queue()),80);self.assertEqual({r["id"] for r in queue.load_queue()},{str(i) for i in range(80)})
    def test_separate_processes_can_initialize_the_same_fresh_outbox(self):
        ready = multiprocessing.Event()
        children = [multiprocessing.Process(target=enqueue_from_process,args=(settings.RECEIPT_QUEUE_PATH,str(i)+"-",self.receipt(),ready)) for i in range(3)]
        try:
            for child in children: child.start()
            ready.set()
            for child in children:
                child.join(20)
                self.assertFalse(child.is_alive(),"Concurrent enqueue process did not finish")
                self.assertEqual(child.exitcode,0)
            self.assertEqual({r["id"] for r in queue.load_queue()},{str(i)+"-"+str(n) for i in range(3) for n in range(20)})
        finally:
            for child in children:
                if child.is_alive(): child.terminate();child.join()
    def initialization_failure(self, code):
        real_connect = queue.sqlite3.connect
        opened = []
        class Connection:
            def __init__(self, db): self.db,self.closed = db,False
            @property
            def row_factory(self): return self.db.row_factory
            @row_factory.setter
            def row_factory(self,value): self.db.row_factory = value
            @property
            def in_transaction(self): return self.db.in_transaction
            def execute(self,sql,*args):
                if sql == "PRAGMA journal_mode=WAL":
                    error = queue.sqlite3.OperationalError("injected initialization contention")
                    error.sqlite_errorcode = code
                    raise error
                return self.db.execute(sql,*args)
            def close(self): self.closed = True;self.db.close()
        def connect(*args,**kwargs):
            db = real_connect(*args,**kwargs)
            if not opened:
                wrapped = Connection(db);opened.append(wrapped);return wrapped
            opened.append(db);return db
        return opened,connect
    def test_busy_wal_initialization_closes_connection_and_retries_without_losing_enqueue(self):
        opened,connect = self.initialization_failure(queue.sqlite3.SQLITE_BUSY)
        with patch.object(queue.sqlite3,"connect",side_effect=connect): queue.enqueue_receipt(self.receipt())
        self.assertEqual(len(opened),2);self.assertTrue(opened[0].closed)
        self.assertEqual([r["id"] for r in queue.load_queue()],["r-1"])
    def test_non_contention_initialization_error_is_closed_and_not_retried(self):
        opened,connect = self.initialization_failure(queue.sqlite3.SQLITE_IOERR)
        with patch.object(queue.sqlite3,"connect",side_effect=connect):
            with self.assertRaises(queue.sqlite3.OperationalError): queue.enqueue_receipt(self.receipt())
        self.assertEqual(len(opened),1);self.assertTrue(opened[0].closed)
    def test_duplicate_id_is_idempotent_but_changed_payload_is_rejected(self):
        row = self.receipt();queue.enqueue_receipt(row);queue.enqueue_receipt(row)
        with self.assertRaises(ValueError): queue.enqueue_receipt({**row,"bundleCID":"other"})
        self.assertEqual(len(queue.load_queue()),1)
    def test_confirmation_requires_exact_content_then_no_resubmit(self):
        row = self.receipt();queue.enqueue_receipt(row);calls = []
        self.assertEqual(queue.flush_queue(lambda r:calls.append(r),lambda _:self.committed(row))["writtenCount"],1)
        queue.flush_queue(lambda r:calls.append(r),lambda _:self.committed(row))
        self.assertEqual(len(calls),1);self.assertEqual(queue.receipt_status(row["id"])["status"],"committed")
    def test_lost_reply_queries_existing_receipt_without_rebroadcast(self):
        row = self.receipt();queue.enqueue_receipt(row);calls = []
        def lost(r): calls.append(r);raise TimeoutError("reply lost")
        queue.flush_queue(lost,lambda _:None)
        self.assertEqual(queue.receipt_status(row["id"])["status"],"unknown")
        queue.flush_queue(lost,lambda _:self.committed(row))
        self.assertEqual(len(calls),1);self.assertEqual(queue.receipt_status(row["id"])["status"],"committed")
    def test_process_exit_after_claim_never_automatically_rebroadcasts(self):
        row = self.receipt();queue.enqueue_receipt(row)
        child = multiprocessing.Process(target=exit_during_write,args=(settings.RECEIPT_QUEUE_PATH,));child.start();child.join(15)
        if child.is_alive(): child.terminate();child.join();self.fail("Test child did not exit")
        self.assertEqual(child.exitcode,7);self.assertEqual(queue.receipt_status(row["id"])["status"],"in_flight")
        calls = [];queue.flush_queue(lambda r:calls.append(r),lambda _:None)
        self.assertEqual(calls,[]);self.assertEqual(queue.receipt_status(row["id"])["status"],"unknown")
    def test_cid_substitution_cannot_confirm_commit(self):
        row = self.receipt();queue.enqueue_receipt(row)
        queue.flush_queue(lambda _:None,lambda _:{**self.committed(row),"bundleCID":"other"})
        self.assertEqual(queue.receipt_status(row["id"])["status"],"unknown")
    def test_json_migration_is_once_and_preserves_original(self):
        path = Path(settings.RECEIPT_QUEUE_PATH);raw = json.dumps([self.receipt()]);path.write_text(raw)
        self.assertEqual(len(queue.load_queue()),1)
        path.write_text(json.dumps([self.receipt("should-not-remigrate")]))
        self.assertEqual([r["id"] for r in queue.load_queue()],["r-1"])
        self.assertTrue(path.exists())
    def test_two_flushers_claim_one_pending_row_once(self):
        row = self.receipt();queue.enqueue_receipt(row);entered,release = threading.Event(),threading.Event();calls = []
        def writer(r): calls.append(r);entered.set();release.wait(5)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(queue.flush_queue,writer,lambda _:self.committed(row))
            self.assertTrue(entered.wait(5))
            second = pool.submit(queue.flush_queue,writer,lambda _:None);second.result(timeout=5)
            release.set();first.result(timeout=5)
        self.assertEqual(len(calls),1);self.assertEqual(queue.receipt_status(row["id"])["status"],"committed")
