#!/usr/bin/env python3
"""Thirty stateful signed access/revoke ordering trials on the activated v2 network.

This is contract scheduling acceptance, not an HTTP/browser throughput benchmark.
Actor keys stay in the existing client directory. Persist intent before every
write; an interrupted broadcast is reconciled read-only and is never retried.
"""
import argparse
import base64
import copy
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
import zipfile

try:
    import accept_signed_workflows_v2 as acceptance
    import resume_signed_capture_v2 as capture
except ModuleNotFoundError:
    from scripts.security import accept_signed_workflows_v2 as acceptance
    from scripts.security import resume_signed_capture_v2 as capture

activation, preparation = acceptance.activation, acceptance.preparation
require, digest, read_json, json_bytes = acceptance.require, acceptance.digest, acceptance.read_json, acceptance.json_bytes
SCHEMA = "EAL_SIGNED_SCHEDULING_V1"
BASELINE_SHA256 = "a9dec06e81eeba5f8ffa9f220e83938e76e0826df46f8a6a77d9dc93f8d75160"
PLAN = [(order, repeat) for order in ("access_first", "revoke_first", "concurrent_submit") for repeat in range(1, 11)]
PLAN_SHA256 = digest(json_bytes(PLAN))


def position(status):
    require(status.get("observed") is True and type(status.get("block")) is int
        and type(status.get("transactionIndex")) is int, "OBSERVED_NATIVE_POSITION_REQUIRED")
    return status["block"], status["transactionIndex"]


def validate_order(order, access, revoke):
    """Use ledger order, never the order of acknowledgements or goroutine starts."""
    a, r = position(access), position(revoke)
    require(a != r and revoke.get("validationCode") == 0 and revoke.get("validationName") == "VALID",
            "REVOKE_MUST_BE_VALID_AT_A_DISTINCT_LEDGER_POSITION")
    require(access.get("validationCode") in (0, 11)
        and access.get("validationName") == {0: "VALID", 11: "MVCC_READ_CONFLICT"}[access["validationCode"]],
        "UNEXPECTED_ACCESS_VALIDATION_CODE")
    require((access["validationCode"] == 0) is (a < r), "ACCESS_VALIDITY_DISAGREES_WITH_LEDGER_ORDER")
    require(order in {v[0] for v in PLAN}, "UNKNOWN_TRIAL_ORDER")
    require(order != "access_first" or a < r, "ACCESS_FIRST_NOT_OBSERVED")
    require(order != "revoke_first" or r < a, "REVOKE_FIRST_NOT_OBSERVED")


def decode_config(settings, pin, certificate, key):
    addresses = settings["FABRIC_ENDORSING_PEERS"].split(",")
    certs = settings["FABRIC_ENDORSING_TLS_CERTS"].split(",")
    require(len(addresses) == len(certs) == 4 and settings["FABRIC_REQUIRED_ENDORSERS"] == 3,
            "REVIEWED_FOUR_ORGANIZATION_THREE_ENDORSER_CONFIGURATION_REQUIRED")
    peers = []
    for org, address, ca in zip(range(1, 4), addresses, certs):
        require(address == f"peer0.org{org}.example.com:{[7051, 9051, 11051][org - 1]}", "REVIEWED_ENDORSER_ENDPOINT_CHANGED")
        peers.append({"address": address, "ca": ca, "msp": f"Org{org}MSP", "serverName": address.split(":")[0]})
    return {"channel": settings["FABRIC_CHANNEL"], "chaincode": settings["FABRIC_CHAINCODE"],
        "msp": settings["FABRIC_MSP_ID"], "certificate": certificate, "key": key, "gatewayPin": pin,
        "peers": peers, "orderer": {"address": settings["FABRIC_ORDERER_ADDRESS"],
            "ca": settings["FABRIC_ORDERER_CA"], "msp": "", "serverName": settings["FABRIC_ORDERER_TLS_HOSTNAME"]}}


class Race(acceptance.Acceptance):
    def __init__(self, activation_path, activation_sha256, client, client_sha256, *, campaign="signed-races-v2"):
        self.activation_path, self.activation_sha = activation_path, activation_sha256
        self.activation, self.prepared, self.preparation_dir, self.signer = acceptance.read_context(activation_path, activation_sha256)
        self.client_private = self.preparation_dir.parent
        require(campaign in {"signed-races-v2", "signed-races-v2-json-recovery"}, "REVIEWED_CAMPAIGN_NAME_REQUIRED")
        name = campaign + "-" + activation_sha256[:12]
        self.private = self.client_private / name
        self.private.mkdir(mode=0o700, exist_ok=True)
        self.public = Path.home() / "eal-experiment-runs" / name
        self.public.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.private / "journal.json"
        self.binary, self.binary_sha = client.resolve(), client_sha256
        require(re.fullmatch(r"[0-9a-f]{64}", client_sha256) and digest(self.binary.read_bytes()) == client_sha256,
                "TRUSTED_CLIENT_BINARY_DIGEST_REQUIRED")
        self.execution = acceptance.utcnow().strftime("%Y%m%dT%H%M%S%fZ")
        self.state = read_json(self.path) if self.path.exists() else {"schema": SCHEMA,
            "activationSHA256": activation_sha256, "runnerSHA256": digest(Path(__file__).read_bytes()),
            "clientSHA256": client_sha256, "planSHA256": PLAN_SHA256, "trials": {}}
        require(self.state.get("schema") == SCHEMA and self.state.get("activationSHA256") == activation_sha256
            and self.state.get("runnerSHA256") == digest(Path(__file__).read_bytes())
            and self.state.get("clientSHA256") == client_sha256 and self.state.get("planSHA256") == PLAN_SHA256,
            "PRESERVED_RACE_JOURNAL_OR_TOOLS_CHANGED")
        dependencies = {Path(m.__file__).name: digest(Path(m.__file__).read_bytes()) for m in (acceptance, capture, activation, preparation)}
        self.state.setdefault("dependencies", dependencies)
        require(self.state["dependencies"] == dependencies, "PRESERVED_OPERATOR_DEPENDENCY_CHANGED")
        self.calls = activation.Calls(self.private / "logs")
        self.tokens, self.keys, self.secrets = {}, {}, []
        self.transport = acceptance.Transport()
        self.identity = Path(self.prepared["enrollment"]["identityDirectory"])
        actor_raw = (self.identity / "actors.json").read_bytes()
        require(digest(actor_raw) == self.activation["registrySHA256"], "ENROLLED_REGISTRY_CHANGED")
        self.actors = {a["actorId"]: a for a in json.loads(actor_raw)["actors"]}
        self.roles = {}
        for role in ("Clinician", "ConsentManager", "Auditor", "Admin"):
            rows = [a for a in self.actors.values() if a["role"] == role]
            require(len(rows) == 1, "SINGLE_ENROLLED_ROLE_REQUIRED:" + role)
            self.roles[role] = rows[0]["actorId"]
        org = self.actors[self.roles["Clinician"]]["organization"]
        for label, same in (("RequesterA", True), ("RequesterB", False)):
            rows = [a for a in self.actors.values() if a["role"] == "Requester" and (a["organization"] == org) is same]
            require(len(rows) == 1, "EXISTING_ENROLLED_REQUESTERS_REQUIRED")
            self.roles[label] = rows[0]["actorId"]
        patients = self.prepared["enrollment"]["patients"]
        require(len(patients) == 1 and len(self.actors) == 6 and all(patients[0] in a["patients"] for a in self.actors.values()),
                "SINGLE_EXISTING_SYNTHETIC_PATIENT_REQUIRED")
        self.patient, self.profile = patients[0], self.prepared["deployment"]["settings"]["PROFILE_VERSION"]
        baseline = Path.home() / "eal-experiment-runs" / ("v2-signed-acceptance-" + activation_sha256[:12]) / "ledger-window.json"
        baseline_raw = baseline.read_bytes()
        require(digest(baseline_raw) == BASELINE_SHA256, "REVIEWED_ACCEPTANCE_PREREQUISITES_REQUIRED")
        self.baseline = json.loads(baseline_raw)
        self.baseline_receipts = {r["id"]: r for r in self.baseline["exports"][preparation.PEERS[0][0]]}
        require(len(self.baseline_receipts) == 10 and all({r["id"]: r for r in rows} == self.baseline_receipts
            for rows in self.baseline["exports"].values()), "BASELINE_EXPORTS_DIFFER")
        publications = [r for r in self.baseline_receipts.values() if r.get("docType") == "PublishReceipt"]
        policies = [r for r in self.baseline_receipts.values() if r.get("docType") == "ConsentReceipt"]
        require(len(publications) == 1 and len(policies) == 3, "REVIEWED_PUBLICATION_AND_THREE_POLICIES_REQUIRED")
        self.publication = publications[0]
        self.original_policy = max(policies, key=lambda r: int(r["policyVersion"]))
        require(self.original_policy["policyVersion"] == "3" and json.loads(self.original_policy["policySnapshotJSON"])["enabled"] is False,
                "REVIEWED_REVOKED_POLICY_V3_REQUIRED")
        self.state.setdefault("firstBlock", self.baseline["blocks"][0]["number"])
        self.state.setdefault("lastBlock", self.baseline["blocks"][-1]["number"])
        self.context = {k: self.prepared["deployment"][k] for k in ("gatewayMSP", "gatewayCertificateSHA256")}
        self.context["registrySHA256"] = self.activation["registrySHA256"]
        self.public_file("activation-report.json", activation_path.read_bytes())
        self.public_file("actors.json", actor_raw)
        self.public_file("baseline-ledger-window.json", baseline_raw)
        self.public_file("PLAN.json", json_bytes({"schema": SCHEMA, "trials": PLAN, "planSHA256": PLAN_SHA256,
            "plannedTransactionSubmissions": 120, "HTTPBusinessPosts": 60, "splitEndorsedBroadcasts": 60,
            "patients": 1, "newPublications": 0, "baselineSHA256": BASELINE_SHA256,
            "boundary": "Repeated stateful contract scheduling trials on one host, not independent clinical samples or performance measurements"}))
        self.public_file("CLIENT-" + self.execution + ".json", json_bytes({"runnerSHA256": self.state["runnerSHA256"],
            "clientSHA256": client_sha256, "python": platform.python_version(), "deployedSourceCommit": self.prepared["source"]["commit"],
            "dependencies": dependencies}))

    def save(self):
        activation.atomic_json(self.path, self.state)
        fd = os.open(self.private, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def expected_receipts(self):
        expected = dict(self.baseline_receipts)
        for trial in self.state["trials"].values():
            for case in trial["httpCases"].values():
                if case.get("receipt"): expected[case["receipt"]["id"]] = case["receipt"]
            for name, candidate in trial["candidates"].items():
                if trial["statuses"].get(name, {}).get("validationCode") == 0:
                    expected[candidate["simulatedReceipt"]["id"]] = candidate["simulatedReceipt"]
        return expected

    def pending_ids(self):
        pending = set()
        for trial in self.state["trials"].values():
            pending.update(c["receiptId"] for c in trial["httpCases"].values())
            pending.update(c["simulatedReceipt"]["id"] for c in trial["candidates"].values())
        return pending

    def preflight(self):
        self.records()
        active = subprocess.run(["pgrep", "-af", r"node.*run-ui-workflow-collection[.]mjs"], capture_output=True, text=True)
        require(active.returncode == 1 and not active.stdout, "ANOTHER_UI_COLLECTION_MUST_FINISH_FIRST")
        endpoint = os.environ.get("DOCKER_HOST") or json.loads(self.calls.run("docker-context", ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}} "]))
        facts = capture.validate_live(self, activation.Engine(endpoint))
        require(len(set(facts["heights"].values())) == 1 and abs((acceptance.utcnow() - datetime.fromisoformat(facts["capturedAt"])).total_seconds()) < 3,
                "PEER_HEIGHTS_OR_GATEWAY_CLOCK_DIFFER")
        self.login()
        audit = self.get("/audit/" + self.patient, "Auditor")
        actual, expected = {r["id"]: r for r in audit["receipts"]}, self.expected_receipts()
        require(len(actual) == len(audit["receipts"]) and all(actual.get(k) == r for k, r in expected.items())
            and set(actual) <= set(expected) | self.pending_ids(), "UNJOURNALED_PATIENT_HISTORY_REQUIRES_REVIEW")
        self.event({"stage": "read-only-preflight", "facts": facts, "observedReceipts": len(actual)})
        source = r'''
import json,sys
from pathlib import Path
from app.core.config import settings
root=Path(settings.FABRIC_ADMIN_MSP)
certs=[p for p in (root/"signcerts").iterdir() if p.is_file()]
keys=[p for p in (root/"keystore").iterdir() if p.is_file()]
if len(certs)!=1 or len(keys)!=1:raise RuntimeError("ONE_EXISTING_GATEWAY_IDENTITY_REQUIRED")
print(json.dumps({"certificate":str(certs[0]),"key":str(keys[0])}))
'''
        paths = json.loads(self.calls.run("gateway-paths-only", ["docker", "exec", "eal-api", "python", "-c", source]))
        self.config = decode_config(self.prepared["deployment"]["settings"], self.context["gatewayCertificateSHA256"], paths["certificate"], paths["key"])
        self.stage_binary()
        self.native("check", [])
        self.save()
        print("PREFLIGHT=PASS|CHAINCODE=1.11|PEERS=7|EXISTING_PATIENTS=1", flush=True)

    def stage_binary(self):
        self.container_binary = "/tmp/eal-signed-race-client-" + self.binary_sha[:16]
        code = r'''
import base64,hashlib,json,os,stat,sys
from pathlib import Path
v=json.load(sys.stdin);raw=base64.b64decode(v["binaryBase64"],validate=True);path=Path(v["path"])
if hashlib.sha256(raw).hexdigest()!=v["sha256"]:raise RuntimeError("BINARY_CHANGED")
if path.exists() or path.is_symlink():
    if path.is_symlink() or not path.is_file() or path.read_bytes()!=raw:raise RuntimeError("EXISTING_BINARY_DIFFERS")
else:
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o700)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
if path.stat().st_mode & 0o077:raise RuntimeError("BINARY_PERMISSIONS_DIFFER")
print(json.dumps({"sha256":hashlib.sha256(path.read_bytes()).hexdigest()}))
'''
        value = json.loads(self.calls.run("stage-client-in-api-tmp", ["docker", "exec", "-i", "eal-api", "python", "-c", code],
            {"binaryBase64": base64.b64encode(self.binary.read_bytes()).decode(), "path": self.container_binary, "sha256": self.binary_sha}))
        require(value == {"sha256": self.binary_sha}, "STAGED_CLIENT_DIFFERS")

    def native(self, action, candidates=None, actor=None):
        payload = {"action": action, "config": self.config, "candidates": candidates or []}
        if actor is not None: payload["actorEnvelope"] = actor
        raw = self.calls.run("native-" + action, ["docker", "exec", "-i", "eal-api", self.container_binary], payload, timeout=110)
        return json.loads(raw)

    def make_case(self, role, operation, parameters, expect):
        actor = self.roles[role]
        envelope = self.signer.sign(self.keys[actor], actor, operation, self.patient, parameters, self.profile)
        return {"signer": role, "payload": envelope, "receiptId": acceptance.observed_receipt_id(envelope), "expect": expect}

    def post_once(self, trial, slot, role, operation, parameters, expect):
        cases = trial["httpCases"]
        route = {"CONSENT_UPSERT": "/consent", "ACCESS_EVALUATE": "/access-request"}[operation]
        if slot not in cases:
            cases[slot] = self.make_case(role, operation, parameters, expect)
            self.save()
        case = cases[slot]
        if case.get("receipt"): return case["receipt"]
        require(not case.get("failed"), "PRESERVED_HTTP_CASE_FAILURE_REQUIRES_REVIEW")
        if not case.get("attempted"):
            case["attempted"] = True; self.save()
            self.event({"stage": "http-intent", "trial": trial["name"], "slot": slot, "route": route, "case": case})
            response = self.request("POST", route, case["signer"], case["payload"])
            case["response"] = response; self.save()
            self.event({"stage": "http-response", "trial": trial["name"], "slot": slot, "response": response})
        response = case.get("response")
        if response is None or response.get("httpStatus") in (None, 503):
            response = self.request("GET", "/requests/" + case["receiptId"], case["signer"])
            self.event({"stage": "http-read-only-reconciliation", "trial": trial["name"], "slot": slot, "response": response})
            require(response.get("httpStatus") == 200 and response.get("jsonObject"), "UNRESOLVED_HTTP_INTENT_NO_AUTOMATIC_REBROADCAST")
            case["reconciled"] = True
        try:
            require(response.get("httpStatus") == 200 and response.get("jsonObject")
                and response["body"].get("status") == "committed", "EXPECTED_COMMITTED_SIGNED_RESPONSE")
            receipt = response["body"]["receipt"]
            acceptance.validate_receipt(receipt, case, self.actors[self.roles[case["signer"]]], self.context)
            require(response["body"].get("receiptId") == receipt["id"], "RETURNED_RECEIPT_ID_DIFFERS")
        except (preparation.PreparationError, KeyError, ValueError):
            case["failed"] = True; self.save(); raise
        case["receipt"] = receipt; self.save()
        return receipt

    def prepare_candidate(self, trial, name, case):
        if name not in trial["candidateCases"]:
            trial["candidateCases"][name] = case; self.save()
        case = trial["candidateCases"][name]
        if name not in trial["candidates"]:
            value = self.native("prepare", actor=case["payload"])
            receipt = value["simulatedReceipt"]
            acceptance.validate_receipt(receipt, case, self.actors[self.roles[case["signer"]]], self.context)
            require(value.get("schema") == "EAL_SIGNED_RACE_CANDIDATE_V1" and value.get("txId") == receipt["txId"]
                and len(value.get("endorsers", [])) == 3, "CANDIDATE_AND_SIMULATED_RECEIPT_DIFFER")
            trial["candidates"][name] = value; self.save()
            self.event({"stage": "candidate-prepared", "trial": trial["name"], "candidate": name, "txId": value["txId"]})
        self.public_file(trial["name"] + "-" + name + "-candidate.json", json_bytes(trial["candidates"][name]))
        return trial["candidates"][name]

    def broadcast_once(self, trial, names):
        require(set(trial["candidates"]) == {"access", "revoke"}, "BOTH_CANDIDATES_MUST_EXIST_BEFORE_ANY_BROADCAST")
        marker = "+".join(names)
        if marker in trial["broadcastIntents"]: return
        candidates = [trial["candidates"][name] for name in names]
        for name in names:
            body = json.loads(trial["candidateCases"][name]["payload"]["body"])
            require(acceptance.utcnow() < datetime.fromisoformat(body["expiresAt"]) - timedelta(seconds=10),
                    "UNSUBMITTED_CANDIDATE_EXPIRED_REQUIRES_REVIEW")
        trial["broadcastIntents"][marker] = {"txIds": [v["txId"] for v in candidates], "at": acceptance.utcnow().isoformat()}
        self.save()  # No write can precede this durable intent.
        self.event({"stage": "broadcast-intent", "trial": trial["name"], "candidates": names, "txIds": [c["txId"] for c in candidates]})
        results = self.native("submit-pair" if len(names) == 2 else "submit", candidates)
        trial.setdefault("broadcastReplies", {})[marker] = results; self.save()
        self.event({"stage": "broadcast-reply", "trial": trial["name"], "results": results})

    def observe(self, trial, name):
        if name in trial["statuses"]: return trial["statuses"][name]
        candidate = trial["candidates"][name]
        deadline = time.monotonic() + 100
        while True:
            result = self.native("status", [candidate])
            self.event({"stage": "native-status-query", "trial": trial["name"], "candidate": name, "result": result})
            require(result.get("txId") == candidate["txId"], "NATIVE_STATUS_TRANSACTION_DIFFERS")
            if result.get("observed") is True:
                position(result)
                trial["statuses"][name] = result; self.save(); return result
            require(time.monotonic() < deadline, "UNRESOLVED_BROADCAST_NO_AUTOMATIC_REBROADCAST")
            time.sleep(1)

    def trial(self, index, order, repeat):
        name = f"{index + 1:02d}-{order}-{repeat:02d}"
        trials = self.state["trials"]
        if name not in trials:
            previous = self.original_policy if index == 0 else trials[f"{index:02d}-{PLAN[index - 1][0]}-{PLAN[index - 1][1]:02d}"]["candidates"]["revoke"]["simulatedReceipt"]
            policy = json.loads(previous["policySnapshotJSON"])
            actual = self.get("/consent/active/" + self.patient, "ConsentManager")
            require(actual.get("policy") == policy and policy["enabled"] is False and policy["version"] == 3 + index * 2,
                    "EXPECTED_PREVIOUS_REVOKED_POLICY_REQUIRED")
            trials[name] = {"name": name, "order": order, "repeat": repeat, "index": index, "previousReceipt": previous,
                "httpCases": {}, "candidateCases": {}, "candidates": {}, "broadcastIntents": {}, "statuses": {},
                "validFrom": (acceptance.utcnow() - timedelta(hours=1)).isoformat(),
                "validUntil": (acceptance.utcnow() + timedelta(days=2)).isoformat()}
            self.save()
        trial = trials[name]
        if trial.get("complete"): return
        previous = trial["previousReceipt"]; version = int(previous["policyVersion"]) + 1
        expect = {"version": version, "decision": "UPDATED", "event": "CONSENT_UPDATE",
            "previousHash": previous["policyHash"], "previousSnapshot": previous["policySnapshotJSON"]}
        org = self.actors[self.roles["RequesterA"]]["organization"]
        setup = self.post_once(trial, "setup", "ConsentManager", "CONSENT_UPSERT", {
            "allowedOrgs": [org], "resourceTypes": ["Observation"], "purpose": "treatment", "enabled": True,
            "validFrom": trial["validFrom"], "validUntil": trial["validUntil"], "expectedVersion": version - 1}, expect)
        params = {"publishReceiptId": self.publication["id"], "targetPart": "bundle", "purpose": "treatment"}
        access_expect = {"version": version, "decision": "GRANTED", "event": "ACCESS_GRANTED", "reason": "Allowed by policy",
            "publicationId": self.publication["id"], "targetCID": self.publication["bundleCID"], "policyHash": setup["policyHash"]}
        access_case = trial["candidateCases"].get("access") or self.make_case("RequesterA", "ACCESS_EVALUATE", params, access_expect)
        access = self.prepare_candidate(trial, "access", access_case)
        revoke_expect = {"version": version + 1, "decision": "REVOKED", "event": "CONSENT_REVOKE",
            "previousHash": setup["policyHash"], "previousSnapshot": setup["policySnapshotJSON"], "previousPolicy": json.loads(setup["policySnapshotJSON"])}
        revoke_case = trial["candidateCases"].get("revoke") or self.make_case("ConsentManager", "CONSENT_REVOKE", {"expectedVersion": version}, revoke_expect)
        revoke = self.prepare_candidate(trial, "revoke", revoke_case)
        require(access["txId"] != revoke["txId"] and access.get("policyRead") == revoke.get("policyRead")
            and access.get("policyRead", {}).get("key") == "consent:" + self.patient
            and access["simulatedReceipt"]["policyHash"] == revoke["simulatedReceipt"]["previousPolicyHash"],
                "BOTH_CANDIDATES_MUST_REFERENCE_THE_SAME_ACTIVE_POLICY")
        if order == "concurrent_submit":
            self.broadcast_once(trial, ["access", "revoke"])
            a, r = self.observe(trial, "access"), self.observe(trial, "revoke")
        else:
            first, second = ("access", "revoke") if order == "access_first" else ("revoke", "access")
            self.broadcast_once(trial, [first]); initial = self.observe(trial, first)
            require(initial["validationCode"] == 0, "ORDERED_FIRST_TRANSACTION_MUST_BE_VALID")
            self.broadcast_once(trial, [second]); self.observe(trial, second)
            a, r = trial["statuses"]["access"], trial["statuses"]["revoke"]
        validate_order(order, a, r)
        # Invalid candidates are retained in raw blocks but must not appear as
        # committed receipts in world state or the public timeline.
        observed = self.request("GET", "/requests/" + access["simulatedReceipt"]["id"], "RequesterA")
        observed_body = observed.get("body") or {}
        require((observed.get("httpStatus") == 200 and observed_body.get("receipt") == access["simulatedReceipt"])
                if a["validationCode"] == 0 else (observed.get("httpStatus") == 404 and observed_body.get("detail", {}).get("status") == "not_observed"),
                "INVALID_ACCESS_RECEIPT_PRESENT_OR_VALID_RECEIPT_MISSING")
        post_expect = {**access_expect, "version": version + 1, "decision": "DENIED", "event": "ACCESS_DENIED", "reason": "Policy disabled", "policyHash": revoke["simulatedReceipt"]["policyHash"]}
        post = self.post_once(trial, "post_revoke", "RequesterA", "ACCESS_EVALUATE", params, post_expect)
        active = self.get("/consent/active/" + self.patient, "ConsentManager")
        require(active.get("policy") == json.loads(revoke["simulatedReceipt"]["policySnapshotJSON"]), "REVOKED_POLICY_CHANGED_AFTER_TRIAL")
        trial["complete"] = True; self.save()
        self.event({"stage": "trial-complete", "trial": name, "access": a, "revoke": r, "postDecision": post["decision"]})
        print(f"TRIAL={order}|repeat={repeat}/10|result=PASS|access={a['validationName']}|post=DENIED", flush=True)

    def capture(self):
        expected = self.expected_receipts()
        audit = self.get("/audit/" + self.patient, "Auditor")
        require(len(audit["receipts"]) == len(expected) and {r["id"]: r for r in audit["receipts"]} == expected,
                "AUDIT_EXPORT_DIFFERS_FROM_EXPECTED_COMMITTED_HISTORY")
        if not self.state.get("captureLastBlock"):
            heights = self.probe("heights")["heights"]
            require(len(set(heights.values())) == 1, "WAIT_FOR_SEVEN_EQUAL_PEER_HEIGHTS")
            self.state["captureLastBlock"] = next(iter(heights.values())) - 1; self.save()
        first, last = self.state["firstBlock"], self.state["captureLastBlock"]
        require(0 <= first <= last and last - first < 500, "BOUNDED_CAPTURE_WINDOW_REQUIRED")
        if not (self.public / "ledger-window.json").exists():
            frozen_sha = next(v["sha256"] for v in self.prepared["source"]["files"] if v["path"] == "scripts/security/capture_evidence_window.py")
            raw = self.calls.run("capture-seven-peers-hex", ["docker", "exec", "eal-api", "python", "-c", capture.BOOTSTRAP,
                capture.CAPTURE_PATH, frozen_sha, "/app", str(first), str(last), self.patient], timeout=1200)
            lines = [line for line in raw.splitlines() if line.startswith("{")]
            require(len(lines) == 1, "ONE_COMPLETE_CAPTURE_PACKET_REQUIRED")
            packet = json.loads(lines[0]); value, wire = packet["capture"], packet["wireObservations"]
            self.validate_capture(value, expected, first, last)
            capture.validate_wire(value, wire, first, last, self.patient)
            self.public_file("capture-wire.json", json_bytes(wire))
            self.public_file("ledger-window.json", json.dumps(value, separators=(",", ":")).encode())
        self.validate_capture(read_json(self.public / "ledger-window.json"), expected, first, last)
        capture.validate_wire(read_json(self.public / "ledger-window.json"), read_json(self.public / "capture-wire.json"), first, last, self.patient)
        self.state["captured"] = True; self.save()

    @staticmethod
    def validate_capture(value, expected, first, last):
        names = {p[0] for p in preparation.PEERS}
        require(value.get("schema") == "EAL_LEDGER_WINDOW_V2" and set(value.get("peerBlocks", {})) == names
            and set(value.get("exports", {})) == names, "SEVEN_PEER_CAPTURE_REQUIRED")
        for name in names:
            blocks, rows = value["peerBlocks"][name], value["exports"][name]
            require([b["number"] for b in blocks] == list(range(first, last + 1)) and blocks == value["blocks"]
                and len(rows) == len(expected) and {r["id"]: r for r in rows} == expected, "CAPTURE_OR_EXPORT_DISAGREEMENT:" + name)

    def execute(self):
        self.preflight()
        for index, (order, repeat) in enumerate(PLAN): self.trial(index, order, repeat)
        self.capture()

    def finish(self, error=None):
        trials = self.state["trials"]
        complete = sum(t.get("complete", False) for t in trials.values())
        passed = complete == 30 and self.state.get("captured") is True and error is None
        summary = {"schema": SCHEMA, "result": "CAPTURE_COMPLETE" if passed else "INCOMPLETE", "capturedAt": acceptance.utcnow().isoformat(),
            "activationSHA256": self.activation_sha, "runnerSHA256": self.state["runnerSHA256"], "clientSHA256": self.binary_sha,
            "plannedTrials": 30, "completedTrials": complete, "plannedTransactionSubmissions": 120, "patientCount": 1,
            "baselineSHA256": BASELINE_SHA256, "baselineReceipts": 10, "observedCommittedReceipts": len(self.expected_receipts()),
            "firstBlock": self.state["firstBlock"], "lastBlock": self.state.get("captureLastBlock"), "trials": trials,
            "error": error, "servicesChanged": False, "performanceMeasurement": False,
            "nativeVerifier": "PENDING_SEPARATE_RAW_ARCHIVE_REVIEW", "newPublications": 0,
            "recovery": self.state.get("recovery"),
            "preservedSetupSubmissions": 1 if self.state.get("recovery") else 0,
            "newPlannedTransactionSubmissions": 119 if self.state.get("recovery") else 120,
            "limits": "Repeated stateful trials on one enrolled patient and one host; operator-provided capture anchors; no protected content release test"}
        self.public_file("SUMMARY-" + self.execution + ".json", json_bytes(self.clean(summary)))
        files = sorted(p for p in self.public.rglob("*") if p.is_file() and not p.name.startswith(("MANIFEST-", ".")))
        for p in files:
            require(not p.is_symlink() and all(s.encode() not in p.read_bytes() for s in self.secrets if s), "PUBLIC_EVIDENCE_SECRET_SCAN_FAILED")
        manifest = "MANIFEST-" + self.execution + ".sha256"
        self.public_file(manifest, "".join(digest(p.read_bytes()) + "  " + p.relative_to(self.public).as_posix() + "\n" for p in files).encode())
        output = self.activation_path.parent / ("EAL_v2_signed_races_" + self.execution + ".zip")
        with zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED) as z:
            for p in [*files, self.public / manifest]: z.write(p, self.public.name + "/" + p.relative_to(self.public).as_posix())
        with output.open("rb") as stream: os.fsync(stream.fileno())
        if passed:
            self.state["completedArchive"] = {"path": str(output), "sha256": digest(output.read_bytes())}; self.save()
        print("SIGNED_RACE_CAPTURE=" + summary["result"], flush=True)
        print(f"COMPLETED_TRIALS={complete}/30", flush=True)
        print("NATIVE_AUDIT=PENDING_RAW_ARCHIVE_REVIEW", flush=True)
        print("ZIP_READY=" + str(output), flush=True)
        print("ZIP_SHA256=" + digest(output.read_bytes()), flush=True)
        if error: print("ERROR=" + error, flush=True)
        return 0 if passed else 1


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--activation-report", type=Path, required=True)
    p.add_argument("--activation-sha256", required=True)
    p.add_argument("--client-binary", type=Path, required=True)
    p.add_argument("--client-sha256", required=True)
    args = p.parse_args()
    run = Race(args.activation_report, args.activation_sha256, args.client_binary, args.client_sha256)
    with (run.private / "run.lock").open("a") as lock:
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e: raise preparation.PreparationError("ANOTHER_SIGNED_RACE_IS_RUNNING") from e
        if run.state.get("completedArchive"):
            archive = run.state["completedArchive"]
            require(digest(Path(archive["path"]).read_bytes()) == archive["sha256"], "COMPLETED_ARCHIVE_CHANGED_OR_MISSING")
            print("SIGNED_RACE_CAPTURE=ALREADY_COMPLETE\nZIP_READY=" + archive["path"], flush=True); return 0
        print("CAMPAIGN_DIR=" + str(run.public), flush=True)
        print("PLANNED_TRIALS=30|PLANNED_TRANSACTION_SUBMISSIONS=120|NEW_PUBLICATIONS=0", flush=True)
        failure = None
        try: run.execute()
        except BaseException as e: failure = str(e) if isinstance(e, preparation.PreparationError) else type(e).__name__
        return run.finish(failure)


if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        print("ERROR=" + (str(e) if isinstance(e, preparation.PreparationError) else type(e).__name__), flush=True)
        sys.exit(1)
