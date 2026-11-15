"""Isolated, authenticated HTTP reference for matched ACCESS_EVALUATE measurements.

Uses the frozen EAL gateway's middleware, request verifier, response builder and
status ownership check. Backend-specific receipt validation retains SQL commit
provenance; no Fabric transaction/issuer evidence is invented.
"""
import ast
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import types

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

try:
    from sql_reference_v2 import SQLReference, Rejected, SCHEMA, sha, timestamp, public_bytes, strict_json, POLICY_DOMAIN
except ModuleNotFoundError:
    from scripts.experiments.sql_reference_v2 import SQLReference, Rejected, SCHEMA, sha, timestamp, public_bytes, strict_json, POLICY_DOMAIN

NATIVE_FILES = ("app/main.py", "app/core/auth.py", "app/core/config.py", "app/routers/auth.py",
                "app/routers/consent.py", "app/services/signed_requests.py")


def clone(function, replacements):
    copied = types.FunctionType(function.__code__, {**function.__globals__, **replacements}, function.__name__, function.__defaults__)
    copied.__annotations__ = function.__annotations__.copy()
    copied.__kwdefaults__ = function.__kwdefaults__
    return copied


class SQLGateway:
    def __init__(self, database, signed_module):
        self.db, self.signed = database, signed_module

    def read_receipt(self, rid):
        row = self.db.receipt(rid)
        if row is None: raise RuntimeError("Receipt does not exist")
        return row

    def policy(self, patient):
        with self.db.connect() as con: return self.db._policy(con, patient)

    def matches(self, row, envelope, request, actor, rid):
        try:
            expected = {"id": rid, "evidenceVersion": "EAL_EVIDENCE_V2", "signedRequestJSON": envelope.body,
                "actorSignature": envelope.signature, "actorId": actor["actorId"], "actorOrg": actor["organization"],
                "actorRole": actor["role"], "actorKeySHA256": sha(public_bytes(actor["publicKeySPKI"])),
                "registrySHA256": self.db.registry_hash, "requestId": request["requestId"],
                "patientPseudoId": request["patientPseudoId"], "profileVersion": request["profileVersion"]}
            if not isinstance(row, dict) or any(row.get(k) != v for k, v in expected.items()): return False
            if row.get("storageBackend") != SCHEMA or not re.fullmatch(r"sql-[0-9a-f]{32}", row.get("sqlCommitId", "")): return False
            if any(row.get(k) for k in ("txId", "issuerId", "issuerMSPID", "issuerCertificateSHA256", "bundleCID", "fileCID")): return False
            at = timestamp(row["txTimestamp"])
            if not timestamp(request["issuedAt"]) <= at <= timestamp(request["expiresAt"]): return False
            policy = self.signed._snapshot(row)
            if policy["patientPseudoId"] != request["patientPseudoId"] or row.get("policyVersion") != str(policy["version"]): return False
            if any((row.get(k) or "") != policy[k] for k in ("validFrom", "validUntil")): return False
            p = request["parameters"]; published = self.read_receipt(p["publishReceiptId"])
            target = published.get("fileCID" if p["targetPart"] == "file" else "bundleCID")
            if (published.get("docType") != "PublishReceipt" or published.get("eventType") != "PUBLISH"
                or published.get("validationPassed") is not True or published["patientPseudoId"] != request["patientPseudoId"]
                or not target or row.get("targetCID") != target or row.get("publishReceiptId") != published["id"]
                or row.get("resourceType") != published["resourceType"] or row.get("requestOrg") != actor["organization"]
                or row.get("purpose") != p["purpose"]): return False
            decision, reason = "GRANTED", "Allowed by policy"
            if not policy["enabled"]: decision, reason = "DENIED", "Policy disabled"
            elif policy["validFrom"] and at < timestamp(policy["validFrom"]): decision, reason = "DENIED", "Policy not yet active"
            elif policy["validUntil"] and at > timestamp(policy["validUntil"]): decision, reason = "DENIED", "Policy expired"
            elif policy["allowedOrgs"] and actor["organization"] not in policy["allowedOrgs"]: decision, reason = "DENIED", "Requesting organization not allowed"
            elif policy["resourceTypes"] and published["resourceType"] not in policy["resourceTypes"]: decision, reason = "DENIED", "Resource type not allowed"
            elif policy["purpose"] and p["purpose"] != policy["purpose"]: decision, reason = "DENIED", "Purpose not allowed"
            return (row.get("validationPassed") is True and row.get("docType") == "AccessReceipt"
                and row.get("evaluationMethod") == "EvaluatePublishedAccessV2" and row.get("decision") == decision
                and row.get("reason") == reason and row.get("eventType") == ("ACCESS_GRANTED" if decision == "GRANTED" else "ACCESS_DENIED")
                and not any(row.get(k) for k in ("mutationMethod", "previousPolicySnapshotJSON", "previousPolicyHash")))
        except (ValueError, TypeError, KeyError, RuntimeError, OSError): return False

    def submit_signed(self, envelope, request, actor, rid):
        if request["operation"] != "ACCESS_EVALUATE": raise ValueError("This reference exposes access measurements only")
        try: stored = self.db.receipt(rid)
        except sqlite3.Error as e: raise self.signed.SignedServiceUnavailable("Pre-submission SQL query unavailable") from e
        if stored is not None:
            if not self.matches(stored, envelope, request, actor, rid): raise ValueError("Request identifier bound to different evidence")
            return stored
        try:
            self.db.submit(envelope.model_dump(), actor["actorId"], "ACCESS_EVALUATE")
        except Rejected as e:
            raise HTTPException(status_code=e.status, detail={"code": e.code, "requestSent": False}) from e
        except sqlite3.Error as e:
            try:
                stored = self.db.receipt(rid)
                if self.matches(stored, envelope, request, actor, rid): return stored
            except sqlite3.Error: pass
            raise self.signed.SignedOutcomeUnknown(rid) from e
        try:
            stored = self.db.receipt(rid)
            if self.matches(stored, envelope, request, actor, rid): return stored
        except (sqlite3.Error, OSError): pass
        raise self.signed.SignedOutcomeUnknown(rid)


def create_application(database, source_root, expected_sources, seed_metadata):
    from app.core import auth
    from app.routers import auth as auth_router
    from app.routers import consent as consent_router
    from app.services import signed_requests

    source_root = Path(source_root)
    actual = {name: sha((source_root / name).read_bytes()) for name in NATIVE_FILES}
    if actual != expected_sources: raise RuntimeError("Frozen gateway source differs")
    if signed_requests.load_registry()[1] != database.registry_hash: raise RuntimeError("Database and HTTP enrollment differ")
    auth._secret()
    if seed_metadata.get("registrySHA256") != database.registry_hash or seed_metadata.get("profileVersion") != database.profile:
        raise RuntimeError("Seed registry/profile differs")
    tree = ast.parse((source_root / "app/main.py").read_text())
    nodes = [n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "authz_middleware"]
    if len(nodes) != 1: raise RuntimeError("One frozen authorization middleware required")
    node = nodes[0]; node.decorator_list = []
    namespace = {"Request": Request, "JSONResponse": JSONResponse, "is_open_path": auth.is_open_path,
        "get_allowed_roles_for_path": auth.get_allowed_roles_for_path, "verify_access_token": auth.verify_access_token}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[])), "frozen-authz-middleware", "exec"), namespace)
    app = FastAPI(title="EAL isolated SQL HTTP reference", version="1")
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
                       allow_credentials=True, allow_methods=["*"], allow_headers=["*"])
    app.middleware("http")(namespace["authz_middleware"])
    app.include_router(auth_router.router)
    gateway = SQLGateway(database, signed_requests)
    replacements = {"read_receipt": gateway.read_receipt, "get_active_consent_policy": gateway.policy,
                    "submit_signed": gateway.submit_signed}
    execute = clone(consent_router.execute_signed, replacements)
    async def access(payload: signed_requests.SignedEnvelope, request: Request):
        return await execute(payload, request, "ACCESS_EVALUATE")
    app.add_api_route("/access-request", access, methods=["POST"])
    app.add_api_route("/requests/{receipt_id}", clone(consent_router.signed_request_status, replacements), methods=["GET"])
    app.add_api_route("/consent/active/{patient}", clone(consent_router.active_consent, replacements), methods=["GET"])

    @app.get("/health")
    def health():
        with database.connect() as con:
            wal = con.execute("PRAGMA journal_mode").fetchone()[0]
            synchronous = con.execute("PRAGMA synchronous").fetchone()[0]
            receipts = con.execute("SELECT count(*) FROM receipts").fetchone()[0]
            sqlite_source = con.execute("SELECT sqlite_source_id()").fetchone()[0]
            compile_options = [r[0] for r in con.execute("PRAGMA compile_options")]
        return {"status": "ok", "backend": SCHEMA, "sqliteVersion": sqlite3.sqlite_version,
            "sqliteSourceId": sqlite_source, "sqliteCompileOptions": compile_options,
            "journalMode": wal, "synchronous": synchronous, "registrySHA256": database.registry_hash,
            "profileVersion": database.profile, "sourceFiles": actual, "seed": seed_metadata,
            "receiptCount": receipts, "serverClock": datetime.now(timezone.utc).isoformat(),
            "toolFiles": {Path(__file__).name: sha(Path(__file__).read_bytes()),
                "sql_reference_v2.py": sha(Path(__import__(SQLReference.__module__, fromlist=["__file__"]).__file__).read_bytes())}}
    return app


def create_from_environment():
    database_path = Path(os.environ["EAL_SQL_DATABASE"])
    metadata = strict_json((database_path.parent / "seed-metadata.json").read_bytes())
    if metadata["seedInputSHA256"] != os.environ["EAL_SQL_SEED_SHA256"]: raise RuntimeError("Reviewed SQL seed changed")
    database = SQLReference(database_path, Path(os.environ["EAL_ACTOR_REGISTRY_PATH"]).read_bytes(),
        os.environ["PROFILE_VERSION"], lambda: datetime.now(timezone.utc).isoformat())
    return create_application(database, "/app", strict_json(os.environ["EAL_SQL_NATIVE_SOURCE_SHA256"]), metadata)
