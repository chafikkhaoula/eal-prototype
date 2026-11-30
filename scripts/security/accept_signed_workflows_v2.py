#!/usr/bin/env python3
"""Capture a bounded signed API workflow; never rebroadcast an unresolved write.

This is functional acceptance on one synthetic patient, not a performance run
or an independent verification of Fabric blocks. Only public evidence is zipped.
"""
import argparse
import base64
import copy
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
from http.client import HTTPException
import importlib.util
import json
import os
import platform
from pathlib import Path
import re
import sys
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
import zipfile

try:
    import activate_prepared_v2 as activation
    import prepare_activation_v2 as preparation
except ModuleNotFoundError:
    from scripts.security import activate_prepared_v2 as activation
    from scripts.security import prepare_activation_v2 as preparation

require, digest = preparation.require, preparation.digest
SCHEMA = "EAL_SIGNED_API_ACCEPTANCE_V1"
BASE = "http://127.0.0.1:8000"
POLICY_DOMAIN = b"EAL_CONSENT_POLICY_V1\n"
PLAN = [
    ("publish", "publication"), ("consent_create", "positive"), ("replay_create", "replay"),
    ("tampered_body", "negative"), ("wrong_session", "negative"), ("wrong_role", "negative"),
    ("outside_patient", "negative"), ("organization_injection", "negative"),
    ("missing_file_part", "negative"), ("wrong_receipt_type", "negative"), ("unknown_publication", "negative"),
    ("grant_v1", "positive"), ("deny_org_v1", "positive"), ("deny_purpose_v1", "positive"),
    ("consent_update", "positive"), ("stale_version", "negative"),
    ("grant_v2", "positive"), ("deny_old_purpose_v2", "positive"),
    ("consent_revoke", "positive"), ("deny_revoked", "positive"),
]
PLAN_HASH = digest(json.dumps(PLAN, separators=(",", ":")).encode())


def utcnow(): return datetime.now(timezone.utc)
def json_bytes(value): return json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode()
def read_json(path): return json.loads(path.read_bytes())
def observed_receipt_id(envelope):
    body = json.loads(envelope["body"])
    return "signed-" + digest((body["actorId"] + "\0" + body["requestId"]).encode())


def read_context(path, expected_sha256):
    raw = path.read_bytes()
    require(digest(raw) == expected_sha256, "ACTIVATION_REPORT_DIGEST_MISMATCH")
    report = json.loads(raw)
    require(report.get("schema") == "EAL_V2_ACTIVATION_V1" and report.get("result") == "ACTIVATED"
        and report.get("definition") == "1.11" and report.get("sequence") == 11
        and report.get("peersVerified") == 7 and report.get("loginCount") == 6
        and report.get("definitionConfirmed") is True
        and all(report.get(key) == "PASS" for key in ("apiLedgerQuery", "unsignedContractRejection", "uiAndProxyHealth")),
        "REVIEWED_ACTIVATION_REQUIRED")
    directory = Path(report["privateStateDirectory"]).resolve().parent
    prepared_path = directory / "prepared-report.json"
    require(digest(prepared_path.read_bytes()) == report["preparationSHA256"], "PREPARATION_REPORT_CHANGED")
    prepared = read_json(prepared_path)
    activation.validate_prepared(prepared, report["preparationSHA256"])
    require(prepared["images"] == report["images"] and prepared["chaincodePackage"]["packageId"] == report["packageId"]
        and prepared["enrollment"]["registrySHA256"] == report["registrySHA256"]
        and Path(report["privateStateDirectory"]).resolve() == directory / "activation", "ACTIVATED_ARTIFACT_BINDING_CHANGED")
    signer_path = directory / "source/scripts/security/signed_client.py"
    row = next(v for v in prepared["source"]["files"] if v["path"] == "scripts/security/signed_client.py")
    require(digest(signer_path.read_bytes()) == row["sha256"], "FROZEN_SIGNER_CHANGED")
    spec = importlib.util.spec_from_file_location("eal_frozen_signer", signer_path)
    signer = importlib.util.module_from_spec(spec); spec.loader.exec_module(signer)
    return report, prepared, directory, signer


class Transport:
    """Preserve received status/body even when JSON parsing or transport fails."""
    def request(self, method, route, payload=None, token=None):
        headers = {"Content-Type": "application/json"}
        if token: headers["Authorization"] = "Bearer " + token
        request = Request(BASE + route, None if payload is None else json_bytes(payload), headers, method=method)
        status = None
        try:
            try: response = urlopen(request, timeout=150)
            except HTTPError as error: response = error
            with response:
                status = response.status
                raw = response.read(4 * 1024**2 + 1)
            require(len(raw) <= 4 * 1024**2, "HTTP_RESPONSE_TOO_LARGE")
            try:
                value = json.loads(raw, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
                valid = isinstance(value, dict)
            except (ValueError, UnicodeError): value, valid = None, False
            return {"httpStatus": status, "body": value, "jsonObject": valid,
                    "rawSHA256": digest(raw), "rawBase64": base64.b64encode(raw).decode()}
        except (OSError, URLError, TimeoutError, HTTPException) as error:
            return {"httpStatus": status, "body": None, "jsonObject": False, "transportError": type(error).__name__}


PROBE = r'''
import hashlib,json,ssl,subprocess,sys
from datetime import datetime,timezone
from pathlib import Path
from app.clients.fabric import fabric_client
from app.core.config import settings
from app.services.signed_requests import load_registry
mode=json.load(sys.stdin)["mode"]
result={"heights":{},"definitions":{},"installed":{},"approved":{}}
for name,port,org in PEERS_LITERAL:
    cert=f"{settings.FABRIC_CRYPTO_BASE}/peerOrganizations/org{org}.example.com/peers/{name}/tls/ca.crt"
    env=fabric_client._peer_env(peer_address=f"{name}:{port}",peer_tls_cert=cert)
    env["CORE_PEER_LOCALMSPID"]=f"Org{org}MSP"
    if org!=1: env["CORE_PEER_MSPCONFIGPATH"]=f"{settings.FABRIC_CRYPTO_BASE}/peerOrganizations/org{org}.example.com/users/Admin@org{org}.example.com/msp"
    def command(args):
        p=subprocess.run(["peer",*args],env=env,capture_output=True,text=True,timeout=45)
        if p.returncode: raise RuntimeError("READ_ONLY_QUERY_FAILED:"+name)
        return p.stdout.strip()
    info=command(["channel","getinfo","-c",settings.FABRIC_CHANNEL])
    if not info.startswith("Blockchain info: "): raise RuntimeError("UNEXPECTED_CHANNEL_INFO")
    result["heights"][name]=json.loads(info[len("Blockchain info: "):])["height"]
    if mode=="preflight":
        result["definitions"][name]=json.loads(command(["lifecycle","chaincode","querycommitted","-C",settings.FABRIC_CHANNEL,"-n",settings.FABRIC_CHAINCODE,"-O","json"]))
        result["installed"][name]=json.loads(command(["lifecycle","chaincode","queryinstalled","-O","json"]))
        if name.startswith("peer0."):
            result["approved"][f"Org{org}MSP"]=json.loads(command(["lifecycle","chaincode","queryapproved","-C",settings.FABRIC_CHANNEL,"-n",settings.FABRIC_CHAINCODE,"--sequence","11","-O","json"]))
if mode=="preflight":
    certs=[p for p in (Path(settings.FABRIC_ADMIN_MSP)/"signcerts").iterdir() if p.is_file()]
    if len(certs)!=1: raise RuntimeError("ONE_GATEWAY_CERTIFICATE_REQUIRED")
    result.update({"registrySHA256":load_registry()[1],"channel":settings.FABRIC_CHANNEL,"chaincode":settings.FABRIC_CHAINCODE,
        "profileVersion":settings.PROFILE_VERSION,"gatewayMSP":settings.FABRIC_MSP_ID,
        "gatewayCertificateSHA256":hashlib.sha256(ssl.PEM_cert_to_DER_cert(certs[0].read_text())).hexdigest(),
        "peerBinarySHA256":hashlib.sha256(Path("/fabric/bin/peer").read_bytes()).hexdigest()})
result["capturedAt"]=datetime.now(timezone.utc).isoformat()
print(json.dumps(result,separators=(",",":")))
'''.replace("PEERS_LITERAL", repr(preparation.PEERS))


def check_policy(receipt, patient, version):
    raw = receipt.get("policySnapshotJSON")
    require(isinstance(raw, str) and digest(POLICY_DOMAIN + raw.encode()) == receipt.get("policyHash"), "POLICY_HASH_MISMATCH")
    policy = json.loads(raw)
    require(policy.get("docType") == "consentPolicy" and policy.get("patientPseudoId") == patient
        and type(policy.get("version")) is int and type(policy.get("enabled")) is bool
        and policy.get("version") == version and receipt.get("policyVersion") == str(version), "POLICY_VERSION_MISMATCH")
    return policy


def validate_receipt(receipt, case, actor, context):
    envelope = case["payload"]; intent = json.loads(envelope["body"])
    expected = {"id": observed_receipt_id(envelope), "evidenceVersion": "EAL_EVIDENCE_V2",
        "signedRequestJSON": envelope["body"], "actorSignature": envelope["signature"],
        "actorId": actor["actorId"], "actorOrg": actor["organization"], "actorRole": actor["role"],
        "actorKeySHA256": digest(base64.urlsafe_b64decode(actor["publicKeySPKI"] + "==")),
        "registrySHA256": context["registrySHA256"], "requestId": intent["requestId"],
        "patientPseudoId": intent["patientPseudoId"], "profileVersion": intent["profileVersion"],
        "validationPassed": True, "issuerMSPID": context["gatewayMSP"],
        "issuerCertificateSHA256": context["gatewayCertificateSHA256"]}
    require(all(receipt.get(k) == v for k, v in expected.items()) and re.fullmatch(r"[0-9a-f]{64}", receipt.get("txId", ""))
        and receipt.get("validationPassed") is True and bool(receipt.get("issuerId"))
        and not receipt.get("bundleCID") and not receipt.get("fileCID"), "SIGNED_RECEIPT_BINDING_MISMATCH")
    at = datetime.fromisoformat(receipt["txTimestamp"].replace("Z", "+00:00"))
    require(datetime.fromisoformat(intent["issuedAt"]) <= at <= datetime.fromisoformat(intent["expiresAt"]), "RECEIPT_OUTSIDE_SIGNED_LIFETIME")
    expected_case = case["expect"]
    policy = check_policy(receipt, intent["patientPseudoId"], expected_case["version"])
    require(receipt.get("decision") == expected_case["decision"] and receipt.get("eventType") == expected_case["event"]
        and receipt.get("validFrom") == policy.get("validFrom")
        and receipt.get("validUntil") == policy.get("validUntil"), "WRONG_BUSINESS_OUTCOME")
    if intent["operation"] == "ACCESS_EVALUATE":
        require(receipt.get("docType") == "AccessReceipt" and receipt.get("evaluationMethod") == "EvaluatePublishedAccessV2"
            and receipt.get("publishReceiptId") == expected_case["publicationId"]
            and receipt.get("targetCID") == expected_case["targetCID"] and receipt.get("requestOrg") == actor["organization"]
            and receipt.get("resourceType") == "Observation" and receipt.get("purpose") == intent["parameters"]["purpose"]
            and receipt.get("reason") == expected_case["reason"] and receipt.get("policyHash") == expected_case["policyHash"]
            and not receipt.get("mutationMethod") and not receipt.get("previousPolicyHash")
            and not receipt.get("previousPolicySnapshotJSON"), "ACCESS_TARGET_OR_POLICY_MISMATCH")
    else:
        p = intent["parameters"]
        require(receipt.get("docType") == "ConsentReceipt" and policy.get("updatedAt") == receipt["txTimestamp"], "POLICY_TIMESTAMP_MISMATCH")
        require(receipt.get("resourceType") == ",".join(policy["resourceTypes"]) and receipt.get("purpose") == policy["purpose"]
            and not receipt.get("evaluationMethod") and not receipt.get("targetCID")
            and not receipt.get("requestOrg") and not receipt.get("publishReceiptId"), "CONSENT_RECEIPT_FIELDS_MISMATCH")
        if intent["operation"] == "CONSENT_UPSERT":
            require(all(policy.get(k) == p[k] for k in ("allowedOrgs", "resourceTypes", "purpose", "enabled", "validFrom", "validUntil"))
                and receipt.get("mutationMethod") == "SignedConsentUpsertV2", "POLICY_MUTATION_MISMATCH")
        else:
            previous = expected_case["previousPolicy"]
            require(policy == {**previous, "enabled": False, "version": previous["version"] + 1, "updatedAt": receipt["txTimestamp"]}
                and receipt.get("mutationMethod") == "SignedConsentRevokeV2", "REVOKE_MUTATION_MISMATCH")
        if p["expectedVersion"]:
            require(receipt.get("previousPolicyHash") == expected_case["previousHash"]
                and receipt.get("previousPolicySnapshotJSON") == expected_case["previousSnapshot"], "POLICY_PREDECESSOR_MISMATCH")
        else:
            require(not receipt.get("previousPolicyHash") and not receipt.get("previousPolicySnapshotJSON"), "UNEXPECTED_POLICY_PREDECESSOR")
    return receipt


class Acceptance:
    def __init__(self, activation_path, activation_sha256, transport=None):
        self.activation_path, self.activation_sha = activation_path, activation_sha256
        self.activation, self.prepared, self.preparation_dir, self.signer = read_context(activation_path, activation_sha256)
        self.client_private = self.preparation_dir.parent
        self.private = self.client_private / ("signed-acceptance-" + activation_sha256[:12])
        self.private.mkdir(mode=0o700, exist_ok=True)
        self.public = Path.home() / "eal-experiment-runs" / ("v2-signed-acceptance-" + activation_sha256[:12])
        self.public.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.private / "journal.json"
        self.state = read_json(self.path) if self.path.exists() else {"schema": SCHEMA, "activationSHA256": activation_sha256,
            "runnerSHA256": digest(Path(__file__).read_bytes()), "planSHA256": PLAN_HASH, "cases": {}}
        require(self.state.get("activationSHA256") == activation_sha256 and self.state.get("planSHA256") == PLAN_HASH
            and self.state.get("runnerSHA256") == digest(Path(__file__).read_bytes()), "ACCEPTANCE_JOURNAL_MISMATCH")
        self.transport = transport or Transport()
        self.calls = activation.Calls(self.private / "logs")
        self.tokens, self.keys, self.secrets = {}, {}, []
        self.execution = utcnow().strftime("%Y%m%dT%H%M%S%fZ")
        self.identity = Path(self.prepared["enrollment"]["identityDirectory"])
        raw = (self.identity / "actors.json").read_bytes()
        require(digest(raw) == self.activation["registrySHA256"], "PUBLIC_REGISTRY_CHANGED")
        self.actors = {a["actorId"]: a for a in json.loads(raw)["actors"]}
        self.roles = {}
        for role in ("Clinician", "ConsentManager", "Auditor", "Admin"):
            rows = [a for a in self.actors.values() if a["role"] == role]
            require(len(rows) == 1, "SINGLE_SYNTHETIC_ROLE_REQUIRED:" + role)
            self.roles[role] = rows[0]["actorId"]
        org = self.actors[self.roles["Clinician"]]["organization"]
        for label, same in (("RequesterA", True), ("RequesterB", False)):
            rows = [a for a in self.actors.values() if a["role"] == "Requester" and (a["organization"] == org) is same]
            require(len(rows) == 1, "TWO_DISTINCT_REQUESTER_ORGANIZATIONS_REQUIRED")
            self.roles[label] = rows[0]["actorId"]
        patients = self.prepared["enrollment"]["patients"]
        require(len(patients) == 1 and len(self.actors) == 6 and all(patients[0] in a["patients"] for a in self.actors.values()), "SINGLE_SHARED_SYNTHETIC_PATIENT_REQUIRED")
        self.patient, self.profile = patients[0], self.prepared["deployment"]["settings"]["PROFILE_VERSION"]
        self.public_file("activation-report.json", activation_path.read_bytes())
        self.public_file("preparation-report.json", (self.preparation_dir / "prepared-report.json").read_bytes())
        self.public_file("actors.json", raw)
        self.public_file("acceptance-runner.py", Path(__file__).read_bytes())
        dependencies = {"python": platform.python_version(), "platform": platform.platform(),
            "deployedSourceCommit": self.prepared["source"]["commit"],
            "operatorActivationSHA256": digest(Path(activation.__file__).read_bytes()),
            "operatorPreparationSHA256": digest(Path(preparation.__file__).read_bytes()),
            "frozenSignerSHA256": digest((self.preparation_dir / "source/scripts/security/signed_client.py").read_bytes()),
            "frozenCaptureSHA256": digest((self.preparation_dir / "source/scripts/security/capture_evidence_window.py").read_bytes())}
        # Runtime/tool facts belong to each execution; the immutable activation
        # and request plan remain unchanged across a resumed session.
        self.public_file("CLIENT-" + self.execution + ".json", json_bytes(dependencies))
        self.public_file("PLAN.json", json_bytes({"schema": SCHEMA, "cases": PLAN, "planSHA256": PLAN_HASH,
            "businessHTTPPosts": 20, "distinctCommittedReceipts": 10, "rejectionControls": 9, "duplicateControls": 1,
            "boundary": "functional signed API acceptance, not browser or performance measurement"}))

    def save(self): activation.atomic_json(self.path, self.state)
    def public_file(self, name, raw):
        path = self.public / name
        if path.exists(): require(path.read_bytes() == raw, "PUBLIC_EVIDENCE_CHANGED:" + name)
        else:
            temporary = path.with_name("." + path.name + ".tmp-" + uuid.uuid4().hex)
            try:
                preparation.write_private(temporary, raw)
                os.link(temporary, path)  # Atomic publication; never overwrite.
                descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try: os.fsync(descriptor)
                finally: os.close(descriptor)
            finally:
                if temporary.exists(): temporary.unlink()
    def clean(self, value):
        if isinstance(value, dict): return {k: ("[REDACTED]" if k.lower() in {"token", "password", "authorization", "secret", "privatekey", "ciphertext"} else self.clean(v)) for k, v in value.items()}
        if isinstance(value, list): return [self.clean(v) for v in value]
        if isinstance(value, str):
            for secret in self.secrets:
                if secret: value = value.replace(secret, "[REDACTED]")
        return value
    def event(self, value):
        path = self.public / "OBSERVATIONS.jsonl"
        if path.exists(): require(not path.read_bytes() or path.read_bytes().endswith(b"\n"), "TRUNCATED_OBSERVATION_JOURNAL_REQUIRES_REVIEW")
        with path.open("ab") as stream:
            stream.write(json.dumps(self.clean({"execution": self.execution, "at": utcnow().isoformat(), **value}), allow_nan=False).encode() + b"\n")
            stream.flush(); os.fsync(stream.fileno())
    def records(self):
        path = self.public / "OBSERVATIONS.jsonl"
        if not path.exists(): return []
        data = path.read_bytes()
        require(not data or data.endswith(b"\n"), "TRUNCATED_OBSERVATION_JOURNAL_REQUIRES_REVIEW")
        try: return [json.loads(line) for line in data.splitlines()]
        except ValueError as error: raise preparation.PreparationError("TRUNCATED_OBSERVATION_JOURNAL_REQUIRES_REVIEW") from error
    def request(self, method, route, role, payload=None):
        response = self.transport.request(method, route, payload, self.tokens[self.roles[role]])
        # Exact clinical HTTP bytes are retained privately; public JSON omits
        # opaque non-JSON text and never contains authentication headers.
        raw = response.get("rawBase64")
        if raw:
            name = "http-" + self.execution + "-" + str(time.time_ns()) + ".bin"
            preparation.write_private(self.private / name, base64.b64decode(raw))
        return self.clean({k: v for k, v in response.items() if k != "rawBase64"})
    def get(self, route, role):
        value = self.request("GET", route, role)
        require(value["httpStatus"] == 200 and value["jsonObject"], "READ_ONLY_API_UNAVAILABLE")
        return value["body"]

    def login(self):
        rows = read_json(self.client_private / "credentials.json")
        require({r["actorId"] for r in rows} == set(self.actors), "CREDENTIAL_ROSTER_MISMATCH")
        self.secrets.extend(r["password"] for r in rows)
        public_users = []
        for row in rows:
            response = self.transport.request("POST", "/auth/login", {"username": row["username"], "password": row["password"]})
            require(response["httpStatus"] == 200 and response["jsonObject"], "LOGIN_FAILED:" + row["actorId"])
            user, token = response["body"]["user"], response["body"]["token"]
            actor = self.actors[row["actorId"]]
            require(all(user.get(k) == actor[k] for k in ("actorId", "organization", "role", "patients", "publicKeySPKI")), "LOGIN_ACTOR_BINDING_CHANGED")
            self.tokens[row["actorId"]] = token; self.secrets.append(token)
            public_users.append({k: user[k] for k in ("actorId", "organization", "role", "patients", "publicKeySPKI")})
            key_path = Path(row["keyFile"]).resolve()
            require(key_path.is_relative_to(self.client_private.resolve()) and key_path.is_file()
                and key_path.stat().st_mode & 0o077 == 0, "PRIVATE_KEY_PACKAGE_PERMISSIONS_OR_PATH")
            if actor["role"] != "Auditor" and actor["role"] != "Admin":
                package = read_json(key_path)
                require(package["actorId"] == actor["actorId"] and package["publicKeySPKI"] == actor["publicKeySPKI"], "CLIENT_KEY_ENROLLMENT_MISMATCH")
                self.secrets.append(package["ciphertext"])
                self.keys[actor["actorId"]] = self.signer.unlock(package, row["password"])
        self.event({"stage": "login", "users": public_users, "businessRequests": 0})

    def probe(self, mode):
        value = self.calls.run("read-only-" + mode, ["docker", "exec", "-i", "eal-api", "python", "-c", PROBE],
                               {"mode": mode}, timeout=420)
        return json.loads(value)

    def preflight(self):
        self.records()
        endpoint = os.environ.get("DOCKER_HOST") or json.loads(self.calls.run("docker-context", ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}} "]))
        engine = activation.Engine(endpoint)
        journal = read_json(Path(self.activation["privateStateDirectory"]) / "journal.json")
        require(journal.get("activated") is True and journal.get("definitionConfirmed") is True
            and journal.get("preparationSHA256") == self.activation["preparationSHA256"], "ACTIVATION_JOURNAL_NOT_CONFIRMED")
        for role in ("api", "ui"):
            container = engine.inspect("eal-" + role)
            require(container["Id"] == journal["objects"][role] and container["Image"] == self.activation["images"][role]["id"]
                and container["State"]["Running"], "ACTIVATED_IMAGE_CHANGED_OR_STOPPED:" + role)
        value = self.probe("preflight")
        require(set(value["definitions"]) == {p[0] for p in preparation.PEERS}
            and all(activation.definition_matches(v, 11) and all(v.get("approvals", {}).get(m) is True for m in preparation.MSPS)
                    for v in value["definitions"].values()), "SEVEN_PEER_DEFINITION_CHANGED")
        package = self.activation["packageId"]
        require(set(value["installed"]) == {p[0] for p in preparation.PEERS}
            and set(value["heights"]) == {p[0] for p in preparation.PEERS}
            and all(package in [row["package_id"] for row in v.get("installed_chaincodes", [])] for v in value["installed"].values())
            and set(value["approved"]) == set(preparation.MSPS)
            and all(activation.definition_matches(v, 11) and activation.package_ids(v.get("source", {})) == [package] for v in value["approved"].values()), "TARGET_PACKAGE_BINDING_CHANGED")
        pinned = self.prepared["deployment"]
        require(all(value.get(k) == pinned[k] for k in ("gatewayMSP", "gatewayCertificateSHA256", "peerBinarySHA256"))
            and value["registrySHA256"] == self.activation["registrySHA256"] and value["profileVersion"] == self.profile
            and value["channel"] == "mychannel" and value["chaincode"] == "receipts", "ACTIVATED_IDENTITY_OR_PROTOCOL_CHANGED")
        require(abs((utcnow() - datetime.fromisoformat(value["capturedAt"])).total_seconds()) < 3, "HOST_GATEWAY_CLOCK_SKEW")
        require(len(set(value["heights"].values())) == 1, "PEER_HEIGHTS_NOT_YET_EQUAL")
        self.login()
        audit = self.get("/audit/" + self.patient, "Auditor")
        active = self.get("/consent/active/" + self.patient, "ConsentManager")
        if "firstBlock" not in self.state:
            require(not audit["receipts"] and active["version"] == 0, "FRESH_ENROLLED_PATIENT_REQUIRED")
            self.state["firstBlock"] = next(iter(value["heights"].values()))
            self.state["validFrom"] = (utcnow() - timedelta(hours=1)).isoformat()
            self.state["validUntil"] = (utcnow() + timedelta(days=7)).isoformat()
            self.save()
        else:
            known = self.expected_receipts()
            actual = {row["id"]: row for row in audit["receipts"]}
            pending = {row["receiptId"] for row in self.state["cases"].values()
                       if row["kind"] == "positive" and not row.get("passed")}
            require(all(actual.get(key) == receipt for key, receipt in known.items())
                and set(actual) <= set(known) | pending, "UNJOURNALED_PATIENT_HISTORY_REQUIRES_REVIEW")
        self.context = {k: value[k] for k in ("registrySHA256", "gatewayMSP", "gatewayCertificateSHA256")}
        self.event({"stage": "preflight", "facts": value})
        print("PREFLIGHT=PASS|CHAINCODE=1.11|PEERS=7|ACTORS=6", flush=True)

    def signed_case(self, name, role, operation, parameters, expect, *, session=None, patient=None, tamper=False):
        existing = self.state["cases"].get(name)
        if existing: return self.run_case(existing)
        actor = self.roles[role]
        envelope = self.signer.sign(self.keys[actor], actor, operation, patient or self.patient, parameters, self.profile)
        if tamper:
            body = json.loads(envelope["body"]); body["parameters"]["purpose"] = "emergency"
            envelope["body"] = json.dumps(body, separators=(",", ":"))
        route = {"CONSENT_UPSERT": "/consent", "CONSENT_REVOKE": "/consent/revoke", "ACCESS_EVALUATE": "/access-request"}[operation]
        kind = dict(PLAN)[name]
        case = {"name": name, "kind": kind, "signer": role, "session": session or role, "route": route,
                "payload": envelope, "receiptId": observed_receipt_id(envelope), "expect": expect}
        return self.run_case(case)

    def run_case(self, case):
        name = case["name"]
        current = self.state["cases"].get(name)
        if current and current.get("passed"): return current
        if current and current.get("failed"): raise preparation.PreparationError("PRESERVED_CASE_FAILURE_REQUIRES_REVIEW:" + name)
        if current:
            case = current
            response = next((v["response"] for v in reversed(self.records()) if v.get("stage") == "response" and v.get("case") == name), None)
            if response is None: response = {"httpStatus": None, "body": None, "jsonObject": False, "transportError": "interrupted_after_intent"}
        else:
            self.state["cases"][name] = case; case["intentRecorded"] = True; self.save()
            self.event({"stage": "intent", "case": name, "request": case})
            response = self.request("POST", case["route"], case["session"], case["payload"])
            self.event({"stage": "response", "case": name, "response": response})
        case["response"] = response; self.save()
        effective = response
        if case["kind"] == "positive" and (response["httpStatus"] is None or response["httpStatus"] == 503):
            status = self.request("GET", "/requests/" + case["receiptId"], case["signer"])
            self.event({"stage": "reconciliation", "case": name, "response": status})
            require(status["httpStatus"] == 200 and status["jsonObject"], "UNRESOLVED_SIGNED_OUTCOME:" + name)
            case["reconciled"] = True; case["reconciliationResponse"] = status; effective = status
        try:
            self.validate_case(case, effective)
        except preparation.PreparationError:
            case["failed"] = True; self.save(); raise
        case["passed"] = True; self.save()
        self.event({"stage": "case-end", "case": name, "passed": True, "reconciled": bool(case.get("reconciled"))})
        print("CASE=" + name + "|PASS", flush=True)
        return case

    def validate_case(self, case, response):
        body = response.get("body") or {}; expect = case["expect"]
        require(response["jsonObject"], "NON_JSON_RESPONSE:" + case["name"])
        if case["kind"] == "negative":
            require(response["httpStatus"] == expect["httpStatus"], "UNEXPECTED_REJECTION_STATUS:" + case["name"])
            if expect.get("code"):
                require(isinstance(body.get("detail"), dict) and body["detail"].get("code") == expect["code"], "UNEXPECTED_REJECTION_CODE:" + case["name"])
            absence = self.request("GET", "/requests/" + case["receiptId"], "Admin")
            self.event({"stage": "rejected-receipt-check", "case": case["name"], "response": absence})
            require(absence["httpStatus"] == 404 and absence["jsonObject"] and absence["body"].get("detail", {}).get("status") == "not_observed", "REJECTED_REQUEST_RECEIPT_EXISTS_OR_UNAVAILABLE")
            current = self.get("/consent/active/" + self.patient, "ConsentManager")
            require(current["policy"] == expect["unchangedPolicy"], "REJECTION_CHANGED_ACTIVE_POLICY")
            return
        require(response["httpStatus"] == 200 and body.get("status") == "committed", "EXPECTED_COMMITTED_RESPONSE:" + case["name"])
        receipt = body.get("receipt", {})
        if case["kind"] == "publication":
            require(body.get("validationPassed") is True and body.get("submittedToFhir") is True
                and receipt.get("docType") == "PublishReceipt" and receipt.get("eventType") == "PUBLISH"
                and receipt.get("patientPseudoId") == self.patient and receipt.get("resourceType") == "Observation"
                and receipt.get("profileVersion") == self.profile and receipt.get("validationPassed") is True
                and receipt.get("bundleCID") == body.get("bundleCID") and bool(body.get("bundleCID"))
                and receipt.get("issuerMSPID") == self.context["gatewayMSP"]
                and receipt.get("issuerCertificateSHA256") == self.context["gatewayCertificateSHA256"]
                and receipt.get("policyVersion") == "0" and receipt.get("purpose") == "treatment"
                and re.fullmatch(r"[0-9a-f]{64}", receipt.get("txId", "")), "PUBLICATION_RECEIPT_MISMATCH")
            fhir = body.get("transactionResponse") or {}
            require(fhir.get("resourceType") == "Bundle" and fhir.get("type") == "transaction-response"
                and len(fhir.get("entry", [])) == 2 and all(str(v.get("response", {}).get("status", "")).split()[0] in {"200", "201"} for v in fhir["entry"]), "FHIR_TRANSACTION_RESPONSE_MISMATCH")
        elif case["kind"] == "replay":
            require(receipt == expect["receipt"] and body.get("receiptId") == receipt["id"], "REPLAY_CREATED_DIFFERENT_EVIDENCE")
        else:
            validate_receipt(receipt, case, self.actors[self.roles[case["signer"]]], self.context)
            require(body.get("receiptId") == receipt["id"], "RETURNED_RECEIPT_REFERENCE_MISMATCH")
        case["receipt"] = receipt

    def execute(self):
        self.preflight()
        cases = self.state["cases"]
        if "publish" in cases: published = self.run_case(cases["publish"])
        else:
            payload = {"patientPseudoId": self.patient, "patientGender": "unknown", "patientBirthDate": "1990-01-01",
                "organizationId": self.actors[self.roles["Clinician"]]["organization"], "purpose": "treatment",
                "observationCode": "8867-4", "observationSystem": "http://loinc.org", "observationDisplay": "Heart rate",
                "effectiveDateTime": utcnow().isoformat(), "valueQuantity": {"value": 72, "unit": "beats/minute", "system": "http://unitsofmeasure.org", "code": "/min"}, "submitToFhir": True}
            published = self.run_case({"name": "publish", "kind": "publication", "session": "Clinician", "route": "/publish-event", "payload": payload, "expect": {}})
        publication = published["receipt"]
        def policy_parameters(version, purpose):
            return {"allowedOrgs": [self.actors[self.roles["RequesterA"]]["organization"]], "resourceTypes": ["Observation"],
                    "purpose": purpose, "enabled": True, "validFrom": self.state["validFrom"], "validUntil": self.state["validUntil"], "expectedVersion": version}
        first = self.signed_case("consent_create", "ConsentManager", "CONSENT_UPSERT", policy_parameters(0, "treatment"),
                                 {"version": 1, "decision": "CREATED", "event": "CONSENT_CREATE"})["receipt"]
        original = cases["consent_create"]
        self.run_case(cases.get("replay_create") or {"name": "replay_create", "kind": "replay", "session": "ConsentManager",
            "signer": "ConsentManager", "route": "/consent", "payload": original["payload"], "receiptId": first["id"], "expect": {"receipt": first}})
        def access(purpose): return {"publishReceiptId": publication["id"], "targetPart": "bundle", "purpose": purpose}
        p1 = json.loads(first["policySnapshotJSON"])
        def rejection(status, code, policy): return {"httpStatus": status, "code": code, "unchangedPolicy": policy}
        rejects = [
            ("tampered_body", "RequesterA", "ACCESS_EVALUATE", access("treatment"), rejection(403, "invalid_actor_proof", p1), {"tamper": True}),
            ("wrong_session", "RequesterA", "ACCESS_EVALUATE", access("treatment"), rejection(403, "invalid_actor_proof", p1), {"session": "RequesterB"}),
            ("wrong_role", "Clinician", "CONSENT_UPSERT", policy_parameters(1, "treatment"), rejection(403, None, p1), {}),
            ("outside_patient", "RequesterA", "ACCESS_EVALUATE", access("treatment"), rejection(403, "invalid_actor_proof", p1), {"patient": "other-" + self.patient}),
            ("organization_injection", "RequesterB", "ACCESS_EVALUATE", {**access("treatment"), "requestingInstitution": self.actors[self.roles["RequesterA"]]["organization"]}, rejection(400, "request_rejected", p1), {}),
            ("missing_file_part", "RequesterA", "ACCESS_EVALUATE", {**access("treatment"), "targetPart": "file"}, rejection(400, "request_rejected", p1), {}),
            ("wrong_receipt_type", "RequesterA", "ACCESS_EVALUATE", {**access("treatment"), "publishReceiptId": first["id"]}, rejection(400, "request_rejected", p1), {}),
            ("unknown_publication", "RequesterA", "ACCESS_EVALUATE", {**access("treatment"), "publishReceiptId": "missing-" + self.activation_sha[:20]}, rejection(404, "target_not_found", p1), {}),
        ]
        for name, role, operation, parameters, expect, extra in rejects:
            self.signed_case(name, role, operation, parameters, expect, **extra)
        def evaluate(name, role, purpose, receipt, decision, reason):
            return self.signed_case(name, role, "ACCESS_EVALUATE", access(purpose), {
                "version": int(receipt["policyVersion"]), "decision": decision,
                "event": "ACCESS_GRANTED" if decision == "GRANTED" else "ACCESS_DENIED", "reason": reason,
                "publicationId": publication["id"], "targetCID": publication["bundleCID"], "policyHash": receipt["policyHash"]})
        evaluate("grant_v1", "RequesterA", "treatment", first, "GRANTED", "Allowed by policy")
        evaluate("deny_org_v1", "RequesterB", "treatment", first, "DENIED", "Requesting organization not allowed")
        evaluate("deny_purpose_v1", "RequesterA", "emergency", first, "DENIED", "Purpose not allowed")
        updated = self.signed_case("consent_update", "ConsentManager", "CONSENT_UPSERT", policy_parameters(1, "emergency"), {
            "version": 2, "decision": "UPDATED", "event": "CONSENT_UPDATE", "previousHash": first["policyHash"], "previousSnapshot": first["policySnapshotJSON"]})["receipt"]
        self.signed_case("stale_version", "ConsentManager", "CONSENT_UPSERT", policy_parameters(1, "treatment"),
                         rejection(409, "policy_conflict", json.loads(updated["policySnapshotJSON"])))
        evaluate("grant_v2", "RequesterA", "emergency", updated, "GRANTED", "Allowed by policy")
        evaluate("deny_old_purpose_v2", "RequesterA", "treatment", updated, "DENIED", "Purpose not allowed")
        revoked = self.signed_case("consent_revoke", "ConsentManager", "CONSENT_REVOKE", {"expectedVersion": 2}, {
            "version": 3, "decision": "REVOKED", "event": "CONSENT_REVOKE", "previousHash": updated["policyHash"],
            "previousSnapshot": updated["policySnapshotJSON"], "previousPolicy": json.loads(updated["policySnapshotJSON"])})["receipt"]
        evaluate("deny_revoked", "RequesterA", "emergency", revoked, "DENIED", "Policy disabled")
        self.capture()

    def expected_receipts(self):
        return {v["receipt"]["id"]: v["receipt"] for v in self.state["cases"].values()
                if v.get("passed") and v["kind"] in {"publication", "positive"}}

    def capture(self):
        expected = self.expected_receipts()
        require(len(expected) == 10 and len(self.state["cases"]) == 20 and all(v.get("passed") for v in self.state["cases"].values()), "WORKFLOW_MATRIX_INCOMPLETE")
        audit = self.get("/audit/" + self.patient, "Auditor")
        require({r["id"]: r for r in audit["receipts"]} == expected and len(audit["receipts"]) == 10, "AUDIT_RECEIPTS_DIFFER_FROM_COMMITTED_CASES")
        self.public_file("audit.json", json_bytes(audit))
        if "lastBlock" not in self.state:
            heights = self.probe("heights")["heights"]
            require(set(heights) == {p[0] for p in preparation.PEERS}
                and len(set(heights.values())) == 1, "PEER_HEIGHTS_NOT_YET_EQUAL")
            self.state["lastBlock"] = next(iter(heights.values())) - 1; self.save()
        first, last = self.state["firstBlock"], self.state["lastBlock"]
        require(0 <= first <= last and last - first < 500, "BOUNDED_CAPTURE_RANGE_REQUIRED")
        destination = self.public / "ledger-window.json"
        if not destination.exists():
            raw = self.calls.run("capture-seven-peers", ["docker", "exec", "eal-api", "python",
                "/app-root/scripts/security/capture_evidence_window.py", "--inside-container", "--first", str(first),
                "--last", str(last), "--patient", self.patient], timeout=600)
            # The capture helper reports progress to stderr, which the private
            # process log combines with stdout. Only its final JSON is exported.
            lines = [line for line in raw.splitlines() if line.startswith("{")]
            require(len(lines) == 1, "CAPTURE_JSON_NOT_UNIQUE")
            self.public_file("ledger-window.json", lines[0].encode())
        value = read_json(destination)
        names = {p[0] for p in preparation.PEERS}
        require(value.get("schema") == "EAL_LEDGER_WINDOW_V2" and set(value["peerBlocks"]) == names and set(value["exports"]) == names,
                "SEVEN_PEER_CAPTURE_REQUIRED")
        for name in names:
            require([b["number"] for b in value["peerBlocks"][name]] == list(range(first, last + 1))
                and value["peerBlocks"][name] == value["blocks"] and {r["id"]: r for r in value["exports"][name]} == expected
                and len(value["exports"][name]) == 10, "CAPTURE_OR_EXPORT_DISAGREEMENT:" + name)
        self.state["captured"] = True; self.save()

    def finish(self, error=None):
        reconciled = sum(bool(v.get("reconciled")) for v in self.state["cases"].values())
        complete = self.state.get("captured") is True and not error
        result = ("COMPLETE_WITH_RECONCILIATION" if reconciled else "PASS") if complete else "INCOMPLETE"
        summary = {"schema": SCHEMA, "result": result, "capturedAt": utcnow().isoformat(), "execution": self.execution,
            "activationSHA256": self.activation_sha, "runnerSHA256": digest(Path(__file__).read_bytes()),
            "planSHA256": PLAN_HASH, "patientPseudoId": self.patient, "profileVersion": self.profile,
            "plannedBusinessHTTPPosts": 20, "expectedDistinctCommittedReceipts": 10,
            "observedDistinctCommittedReceipts": len(self.expected_receipts()), "completedCases": sum(v.get("passed", False) for v in self.state["cases"].values()),
            "reconciledCases": reconciled, "firstBlock": self.state.get("firstBlock"), "lastBlock": self.state.get("lastBlock"),
            "error": error, "cases": self.state["cases"], "servicesChanged": False, "browserDriven": False,
            "performanceMeasurement": False, "nativeVerifier": "PENDING_INDEPENDENT_RAW_ARCHIVE_REVIEW",
            "trustLimits": "One host/operator, static enrollment, gateway clock/publication assertions, unauthenticated external anchors; this API capture does not prove protected content release.",
            "nextAction": "REVIEW_RAW_ARCHIVE_AND_RUN_NATIVE_VERIFIER" if complete else "REVIEW_PRESERVED_FAILURE_BEFORE_MORE_WRITES"}
        self.public_file("SUMMARY-" + self.execution + ".json", json_bytes(self.clean(summary)))
        files = sorted(p for p in self.public.rglob("*") if p.is_file()
                       and not p.name.startswith(("MANIFEST-", ".")))
        for path in files:
            require(not path.is_symlink() and all(secret.encode() not in path.read_bytes() for secret in self.secrets if secret), "PUBLIC_EVIDENCE_SECRET_SCAN_FAILED")
        manifest = "".join(digest(p.read_bytes()) + "  " + p.relative_to(self.public).as_posix() + "\n" for p in files)
        name = "MANIFEST-" + self.execution + ".sha256"; self.public_file(name, manifest.encode())
        output = self.activation_path.parent / ("EAL_v2_signed_acceptance_" + self.execution + ".zip")
        with zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED) as archive:
            for path in [*files, self.public / name]: archive.write(path, self.public.name + "/" + path.relative_to(self.public).as_posix())
        with output.open("rb") as stream: os.fsync(stream.fileno())
        if complete:
            self.state["completedArchive"] = {"path": str(output), "sha256": digest(output.read_bytes()), "result": result}
            self.save()
        print("SIGNED_API_ACCEPTANCE=" + result, flush=True)
        print("COMMITTED_RECEIPTS=" + str(summary["observedDistinctCommittedReceipts"]) + "/10", flush=True)
        print("CASES=" + str(summary["completedCases"]) + "/20", flush=True)
        print("ZIP_READY=" + str(output), flush=True)
        if error: print("ERROR=" + error, flush=True)
        return 0 if complete else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--activation-report", type=Path, required=True)
    parser.add_argument("--activation-sha256", required=True)
    args = parser.parse_args()
    run = Acceptance(args.activation_report, args.activation_sha256)
    with (run.private / "run.lock").open("w") as lock:
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error: raise preparation.PreparationError("ANOTHER_ACCEPTANCE_IS_RUNNING") from error
        if run.state.get("completedArchive"):
            archive = run.state["completedArchive"]
            require(digest(Path(archive["path"]).read_bytes()) == archive["sha256"], "COMPLETED_ARCHIVE_CHANGED_OR_MISSING")
            print("SIGNED_API_ACCEPTANCE=ALREADY_COMPLETE", flush=True)
            print("ZIP_READY=" + archive["path"], flush=True)
            return 0
        print("CAMPAIGN_DIR=" + str(run.public), flush=True)
        print("PLANNED_BUSINESS_POSTS=20|DISTINCT_RECEIPTS=10|REJECTIONS=9|REPLAY=1", flush=True)
        failure = None
        try: run.execute()
        except BaseException as error:
            failure = str(error) if isinstance(error, preparation.PreparationError) else type(error).__name__
        return run.finish(failure)


if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as error:
        print("ERROR=" + (str(error) if isinstance(error, preparation.PreparationError) else type(error).__name__), flush=True)
        sys.exit(1)
