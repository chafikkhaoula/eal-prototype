"""History-preserving SQLite reference for EAL v2 functional comparisons.

This module is not an HTTP/FHIR/IPFS benchmark. Its caller supplies the trusted
session identity and server clock. Offline replay explicitly uses recorded
proposal times. SQL commit provenance is separate from Fabric provenance.
"""
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

SCHEMA = "EAL_SQL_REFERENCE_V1"
REQUEST_DOMAIN = b"EAL_SIGNED_REQUEST_V1\n"
POLICY_DOMAIN = b"EAL_CONSENT_POLICY_V1\n"
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}\Z")
TIME = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:[.,](\d+))?(Z|[+-]\d{2}:\d{2})\Z")
CORE_FIELDS = """docType id patientPseudoId eventType bundleCID fileCID decision reason
requestOrg resourceType purpose policyVersion profileVersion validationPassed txTimestamp
validFrom validUntil mutationMethod evaluationMethod policySnapshotJSON policyHash
previousPolicySnapshotJSON previousPolicyHash evidenceVersion actorId actorOrg actorRole
actorKeySHA256 registrySHA256 requestId signedRequestJSON actorSignature publishReceiptId targetCID""".split()
PARAMETERS = {
    "CONSENT_UPSERT": {"allowedOrgs", "resourceTypes", "purpose", "enabled", "validFrom", "validUntil", "expectedVersion"},
    "CONSENT_REVOKE": {"expectedVersion"},
    "ACCESS_EVALUATE": {"publishReceiptId", "targetPart", "purpose"},
}


class Rejected(ValueError):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code = status, code


def check(condition, status=400, code="request_rejected", message="Request rejected"):
    if not condition:
        raise Rejected(status, code, message)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    if isinstance(raw, bytes): raw = raw.decode("utf-8")
    def pairs(rows):
        result = {}
        for key, value in rows:
            if key in result: raise ValueError("Duplicate JSON member")
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))
    def visit(item, depth=0):
        if depth > 80: raise ValueError("JSON nesting limit exceeded")
        if isinstance(item, dict):
            for v in item.values(): visit(v, depth + 1)
        elif isinstance(item, list):
            for v in item: visit(v, depth + 1)
    visit(value)
    return value


def public_bytes(value):
    check(isinstance(value, str), message="Base64url string required")
    try: raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, UnicodeError) as error: raise Rejected(400, "request_rejected", "Invalid base64url") from error
    check(base64.urlsafe_b64encode(raw).decode().rstrip("=") == value, message="Noncanonical base64url")
    return raw


def timestamp(value):
    """RFC3339 instant as integer nanoseconds; no float or microsecond rounding."""
    check(isinstance(value, str) and len(value) <= 16384, message="RFC3339 timestamp required")
    match = TIME.fullmatch(value)
    check(match is not None, message="RFC3339 timestamp with timezone required")
    try:
        base = datetime.fromisoformat(match[1] + ("+00:00" if match[3] == "Z" else match[3]))
        delta = base.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    except ValueError as error: raise Rejected(400, "request_rejected", "Invalid timestamp") from error
    return (delta.days * 86400 + delta.seconds) * 10**9 + int(((match[2] or "") + "0" * 9)[:9])


def utc_stamp(value):
    seconds, nanos = divmod(timestamp(value), 10**9)
    date = datetime.fromtimestamp(seconds, timezone.utc)
    text = f"{date.year:04d}-{date.month:02d}-{date.day:02d}T{date.hour:02d}:{date.minute:02d}:{date.second:02d}"
    return text + (("." + f"{nanos:09d}".rstrip("0")) if nanos else "") + "Z"


def policy_json(policy):
    # Match the versioned Go struct encoding used by EAL_CONSENT_POLICY_V1.
    # This deliberately does not advertise RFC8785/JCS canonicalization.
    raw = json.dumps(policy, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    for before, after in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        raw = raw.replace(before, after)
    return raw


def projection(receipt):
    return {key: receipt.get(key, False if key == "validationPassed" else "") for key in CORE_FIELDS}


def verify(envelope, session_actor, operation, actors, profile, now):
    try:
        check(operation in PARAMETERS)
        session = actors.get(session_actor)
        roles = {"Requester", "Admin"} if operation == "ACCESS_EVALUATE" else {"ConsentManager", "Admin"}
        check(session is not None and session["enabled"] is True and session["role"] in roles,
            403, "invalid_actor_proof", "Authenticated role cannot use this operation")
        check(isinstance(envelope, dict) and set(envelope) == {"body", "signature"})
        body, signature = envelope["body"], envelope["signature"]
        check(isinstance(body, str) and 0 < len(body.encode("utf-8")) <= 16384)
        request = strict_json(body)
        fields = {"schema", "actorId", "operation", "requestId", "issuedAt", "expiresAt", "patientPseudoId", "profileVersion", "parameters"}
        check(isinstance(request, dict) and set(request) == fields and request["schema"] == "EAL_SIGNED_REQUEST_V1")
        check(all(isinstance(request[k], str) and request[k] for k in fields - {"parameters"}))
        check(IDENTIFIER.fullmatch(request["actorId"]) and IDENTIFIER.fullmatch(request["requestId"]))
        op, p = request["operation"], request["parameters"]
        check(op in PARAMETERS and isinstance(p, dict) and set(p) == PARAMETERS[op] and all(v is not None for v in p.values()))
        if "expectedVersion" in p:
            check(type(p["expectedVersion"]) is int and 0 <= p["expectedVersion"] < 2147483647)
        if op == "CONSENT_UPSERT":
            check(type(p["enabled"]) is bool)
            for field in ("allowedOrgs", "resourceTypes"):
                check(isinstance(p[field], list) and p[field] and all(isinstance(v, str) and v.strip() for v in p[field]))
            check(all(isinstance(p[k], str) for k in ("purpose", "validFrom", "validUntil")) and p["purpose"].strip())
            start = timestamp(p["validFrom"]) if p["validFrom"] else None
            end = timestamp(p["validUntil"]) if p["validUntil"] else None
            check(start is None or end is None or end >= start)
        if op == "ACCESS_EVALUATE":
            check(all(isinstance(v, str) and v for v in p.values()) and p["targetPart"] in {"file", "bundle"})
        check(request["actorId"] == session_actor and op == operation, 403, "invalid_actor_proof", "Signed actor/operation differs from authenticated session/route")
        actor = actors.get(session_actor)
        roles = {"Requester", "Admin"} if op == "ACCESS_EVALUATE" else {"ConsentManager", "Admin"}
        check(actor is not None and actor["enabled"] is True and actor["role"] in roles
            and request["patientPseudoId"] in actor["patients"], 403, "invalid_actor_proof", "Actor role, enrollment or patient scope rejected")
        key = serialization.load_der_public_key(public_bytes(actor["publicKeySPKI"]))
        check(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1))
        raw = public_bytes(signature); check(len(raw) == 64)
        der = utils.encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        try: key.verify(der, REQUEST_DOMAIN + body.encode(), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as error: raise Rejected(403, "invalid_actor_proof", "Invalid actor signature") from error
        issued, expires, current = timestamp(request["issuedAt"]), timestamp(request["expiresAt"]), timestamp(now)
        check(0 < expires - issued <= 300 * 10**9 and issued <= current <= expires, message="Request outside signed lifetime")
        check(request["profileVersion"] == profile, message="Profile mismatch")
        return request, actor
    except Rejected: raise
    except (ValueError, TypeError, KeyError, RecursionError, UnicodeError) as error:
        raise Rejected(400, "request_rejected", "Malformed signed request") from error


DDL = """
CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE receipts (
 sequence INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
 patient TEXT NOT NULL, receipt_json TEXT NOT NULL CHECK(json_valid(receipt_json)));
CREATE TABLE policy_history (
 patient TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0),
 snapshot TEXT NOT NULL CHECK(json_valid(snapshot)), hash TEXT NOT NULL,
 receipt_id TEXT NOT NULL UNIQUE REFERENCES receipts(id), PRIMARY KEY(patient,version));
CREATE TABLE policies (
 patient TEXT PRIMARY KEY, version INTEGER NOT NULL, snapshot TEXT NOT NULL, hash TEXT NOT NULL,
 FOREIGN KEY(patient,version) REFERENCES policy_history(patient,version) DEFERRABLE INITIALLY DEFERRED);
CREATE TABLE nonces (
 actor TEXT NOT NULL, request_id TEXT NOT NULL, body_sha256 TEXT NOT NULL,
 signature TEXT NOT NULL, receipt_id TEXT NOT NULL UNIQUE REFERENCES receipts(id), PRIMARY KEY(actor,request_id));
"""


class SQLReference:
    def __init__(self, path, registry_bytes, profile, clock):
        self.path, self.registry_bytes, self.profile, self.clock = Path(path).resolve(), registry_bytes, profile, clock
        self.registry_hash = sha(registry_bytes)
        registry = strict_json(registry_bytes)
        check(isinstance(registry, dict) and set(registry) == {"schema", "actors"}
            and registry["schema"] == "EAL_ACTOR_REGISTRY_V1" and isinstance(registry["actors"], list))
        self.actors = {}
        for actor in registry["actors"]:
            check(set(actor) == {"actorId", "organization", "role", "publicKeySPKI", "patients", "enabled"}
                and actor["actorId"] not in self.actors and isinstance(actor["actorId"], str)
                and IDENTIFIER.fullmatch(actor["actorId"]) and isinstance(actor["organization"], str) and actor["organization"]
                and actor["role"] in {"Clinician", "ConsentManager", "Requester", "Auditor", "Admin"}
                and type(actor["enabled"]) is bool and isinstance(actor["patients"], list)
                and actor["patients"] and all(isinstance(p, str) and p for p in actor["patients"]))
            public = serialization.load_der_public_key(public_bytes(actor["publicKeySPKI"]))
            check(isinstance(public, ec.EllipticCurvePublicKey) and isinstance(public.curve, ec.SECP256R1))
            self.actors[actor["actorId"]] = actor
        check(bool(self.actors) and isinstance(profile, str) and profile)
        with self.connect() as con:
            expected = {"schema": SCHEMA, "registrySHA256": self.registry_hash, "profileVersion": profile}
            check(dict(con.execute("SELECT key,value FROM metadata")) == expected, message="Database enrollment/profile/schema mismatch")

    @classmethod
    def create(cls, path, registry_bytes, profile, clock):
        path = Path(path).resolve()
        # Creation is exclusive. Failed initialization remains available for review.
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600); os.close(descriptor)
        con = sqlite3.connect(path, isolation_level=None, timeout=10)
        try:
            check(con.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal")
            con.execute("PRAGMA synchronous=FULL"); con.execute("PRAGMA foreign_keys=ON")
            con.executescript("BEGIN IMMEDIATE;" + DDL)
            for table in ("receipts", "policy_history", "nonces", "metadata"):
                for verb in ("UPDATE", "DELETE"):
                    con.execute(f"CREATE TRIGGER {table}_no_{verb.lower()} BEFORE {verb} ON {table} BEGIN SELECT RAISE(ABORT,'immutable reference history'); END")
            for row in (("schema", SCHEMA), ("registrySHA256", sha(registry_bytes)), ("profileVersion", profile)):
                con.execute("INSERT INTO metadata VALUES (?,?)", row)
            con.commit()
        except BaseException:
            if con.in_transaction: con.rollback()
            raise
        finally: con.close()
        return cls(path, registry_bytes, profile, clock)

    @contextmanager
    def connect(self):
        con = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=10)
        try:
            con.execute("PRAGMA foreign_keys=ON"); con.execute("PRAGMA synchronous=FULL")
            check(con.execute("PRAGMA journal_mode").fetchone()[0] == "wal", message="WAL configuration changed")
            yield con
        finally: con.close()

    @contextmanager
    def transaction(self):
        with self.connect() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                yield con
                con.commit()
            except BaseException:
                if con.in_transaction: con.rollback()
                raise

    @staticmethod
    def _read_receipt(con, rid):
        row = con.execute("SELECT receipt_json FROM receipts WHERE id=?", (rid,)).fetchone()
        return strict_json(row[0]) if row else None

    @staticmethod
    def _policy(con, patient):
        row = con.execute("SELECT version,snapshot,hash FROM policies WHERE patient=?", (patient,)).fetchone()
        if row is None: return None
        version, raw, digest = row
        policy = strict_json(raw)
        check(policy["patientPseudoId"] == patient and policy["version"] == version and sha(POLICY_DOMAIN + raw.encode()) == digest,
            message="Stored policy is inconsistent")
        prior = con.execute("SELECT snapshot,hash FROM policy_history WHERE patient=? AND version=?", (patient, version)).fetchone()
        check(prior == (raw, digest), message="Current policy differs from preserved history")
        return policy

    def _store(self, con, receipt):
        receipt = {**receipt, "storageBackend": SCHEMA, "sqlCommitId": "sql-" + uuid.uuid4().hex}
        con.execute("INSERT INTO receipts(id,patient,receipt_json) VALUES (?,?,?)",
            (receipt["id"], receipt["patientPseudoId"], json.dumps(receipt, separators=(",", ":"), allow_nan=False)))
        return receipt

    def seed_publication(self, record):
        """Trusted replay seed, not a claimed independent SQL publication trial."""
        check(record.get("docType") == "PublishReceipt" and record.get("eventType") == "PUBLISH"
            and record.get("validationPassed") is True and bool(record.get("id"))
            and bool(record.get("bundleCID") or record.get("fileCID")) and bool(record.get("resourceType"))
            and record.get("profileVersion") == self.profile and record.get("policyVersion") == "0")
        check(any(record.get("patientPseudoId") in a["patients"] for a in self.actors.values()))
        core = projection(record)
        check(not any(core[k] for k in ("actorSignature", "signedRequestJSON", "policyHash", "policySnapshotJSON")))
        with self.transaction() as con:
            check(self._read_receipt(con, core["id"]) is None, message="Publication ID already exists")
            return self._store(con, core)

    def _after_policy_write(self, con):
        """Unit-test crash/rollback boundary. Not a remotely callable option."""

    def submit(self, envelope, session_actor, operation):
        now = utc_stamp(self.clock())
        request, actor = verify(envelope, session_actor, operation, self.actors, self.profile, now)
        patient, parameters, operation = request["patientPseudoId"], request["parameters"], request["operation"]
        rid = "signed-" + sha((actor["actorId"] + "\0" + request["requestId"]).encode())
        with self.transaction() as con:
            published = None
            if operation == "ACCESS_EVALUATE":
                published = self._read_receipt(con, parameters["publishReceiptId"])
                check(published is not None, 404, "target_not_found", "Publication not found")
                check(published["docType"] == "PublishReceipt" and published["eventType"] == "PUBLISH"
                    and published["validationPassed"] is True and published["patientPseudoId"] == patient
                    and bool(published["fileCID" if parameters["targetPart"] == "file" else "bundleCID"]), message="Publication does not match signed target")
            existing = self._read_receipt(con, rid)
            if existing:
                check(existing.get("signedRequestJSON") == envelope["body"] and existing.get("actorSignature") == envelope["signature"], message="Nonce bound to different evidence")
                return existing
            previous = self._policy(con, patient)
            receipt = {k: "" for k in CORE_FIELDS}
            receipt.update(id=rid, patientPseudoId=patient, profileVersion=self.profile, validationPassed=True, txTimestamp=now,
                evidenceVersion="EAL_EVIDENCE_V2", actorId=actor["actorId"], actorOrg=actor["organization"], actorRole=actor["role"],
                actorKeySHA256=sha(public_bytes(actor["publicKeySPKI"])), registrySHA256=self.registry_hash,
                requestId=request["requestId"], signedRequestJSON=envelope["body"], actorSignature=envelope["signature"])
            if operation != "ACCESS_EVALUATE":
                expected = parameters["expectedVersion"]
                check((previous["version"] if previous else 0) == expected, 409, "policy_conflict", "Expected version differs from current policy")
                if operation == "CONSENT_UPSERT":
                    policy = {"docType": "consentPolicy", "patientPseudoId": patient,
                        **{k: parameters[k] for k in ("allowedOrgs", "resourceTypes", "purpose", "enabled", "validFrom", "validUntil")},
                        "version": expected + 1, "updatedAt": now}
                    event, decision = ("CONSENT_UPDATE", "UPDATED") if previous else ("CONSENT_CREATE", "CREATED")
                    method = "SignedConsentUpsertV2"
                else:
                    check(previous is not None and previous["enabled"] is True, message="Consent absent or already revoked")
                    policy = {**previous, "enabled": False, "version": previous["version"] + 1, "updatedAt": now}
                    event, decision, method = "CONSENT_REVOKE", "REVOKED", "SignedConsentRevokeV2"
                snapshot = policy_json(policy)
                receipt.update(docType="ConsentReceipt", eventType=event, decision=decision, resourceType=",".join(policy["resourceTypes"]),
                    purpose=policy["purpose"], mutationMethod=method, policySnapshotJSON=snapshot, policyHash=sha(POLICY_DOMAIN + snapshot.encode()))
                if previous:
                    prior = policy_json(previous)
                    receipt.update(previousPolicySnapshotJSON=prior, previousPolicyHash=sha(POLICY_DOMAIN + prior.encode()))
            else:
                check(previous is not None, message="Consent policy does not exist")
                policy = previous
                decision, reason = "GRANTED", "Allowed by policy"
                if not policy["enabled"]: decision, reason = "DENIED", "Policy disabled"
                elif policy["validFrom"] and timestamp(now) < timestamp(policy["validFrom"]): decision, reason = "DENIED", "Policy not yet active"
                elif policy["validUntil"] and timestamp(now) > timestamp(policy["validUntil"]): decision, reason = "DENIED", "Policy expired"
                elif policy["allowedOrgs"] and actor["organization"] not in policy["allowedOrgs"]: decision, reason = "DENIED", "Requesting organization not allowed"
                elif policy["resourceTypes"] and published["resourceType"] not in policy["resourceTypes"]: decision, reason = "DENIED", "Resource type not allowed"
                elif policy["purpose"] and parameters["purpose"] != policy["purpose"]: decision, reason = "DENIED", "Purpose not allowed"
                receipt.update(docType="AccessReceipt", eventType="ACCESS_GRANTED" if decision == "GRANTED" else "ACCESS_DENIED",
                    decision=decision, reason=reason, requestOrg=actor["organization"], resourceType=published["resourceType"],
                    purpose=parameters["purpose"], evaluationMethod="EvaluatePublishedAccessV2", publishReceiptId=published["id"],
                    targetCID=published["fileCID" if parameters["targetPart"] == "file" else "bundleCID"],
                    policySnapshotJSON=policy_json(policy), policyHash=sha(POLICY_DOMAIN + policy_json(policy).encode()))
            receipt.update(policyVersion=str(policy["version"]), validFrom=policy["validFrom"], validUntil=policy["validUntil"])
            receipt = self._store(con, receipt)
            if operation != "ACCESS_EVALUATE":
                con.execute("INSERT INTO policies VALUES (?,?,?,?) ON CONFLICT(patient) DO UPDATE SET version=excluded.version,snapshot=excluded.snapshot,hash=excluded.hash",
                    (patient, policy["version"], receipt["policySnapshotJSON"], receipt["policyHash"]))
                self._after_policy_write(con)
                con.execute("INSERT INTO policy_history VALUES (?,?,?,?,?)", (patient, policy["version"], receipt["policySnapshotJSON"], receipt["policyHash"], rid))
            con.execute("INSERT INTO nonces VALUES (?,?,?,?,?)", (actor["actorId"], request["requestId"], sha(envelope["body"].encode()), envelope["signature"], rid))
            return receipt

    def receipt(self, rid):
        with self.connect() as con: return self._read_receipt(con, rid)

    def export(self):
        with self.connect() as con:
            con.execute("BEGIN")
            check(con.execute("PRAGMA integrity_check").fetchone() == ("ok",) and not con.execute("PRAGMA foreign_key_check").fetchall(), message="SQL integrity check failed")
            return {"schema": SCHEMA, "sqliteVersion": sqlite3.sqlite_version, "registrySHA256": self.registry_hash,
                "profileVersion": self.profile, "journalMode": con.execute("PRAGMA journal_mode").fetchone()[0],
                "synchronous": con.execute("PRAGMA synchronous").fetchone()[0],
                "receipts": [strict_json(r[0]) for r in con.execute("SELECT receipt_json FROM receipts ORDER BY sequence")],
                "currentPolicies": [self._policy(con, r[0]) for r in con.execute("SELECT patient FROM policies ORDER BY patient")],
                "policyHistory": [{"patientPseudoId":p,"version":v,"policySnapshotJSON":s,"policyHash":h,"receiptId":r}
                    for p,v,s,h,r in con.execute("SELECT patient,version,snapshot,hash,receipt_id FROM policy_history ORDER BY patient,version")],
                "consumedNonces": con.execute("SELECT count(*) FROM nonces").fetchone()[0]}

    def backup(self, destination):
        descriptor = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600); os.close(descriptor)
        with self.connect() as source:
            target = sqlite3.connect(destination)
            try: source.backup(target)
            finally: target.close()
