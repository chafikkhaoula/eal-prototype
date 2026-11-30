#!/usr/bin/env python3
"""Recover the reviewed pre-broadcast JSON failure without replaying old intents.

Read-only checks must prove the known helper error, seven equal ledgers, both
old candidates absent, and exactly the original history plus committed setup.
Only then seed a separate campaign, retain the failed attempt, and generate
fresh signed candidates. The original journal and archive remain unchanged.
"""
import argparse
import base64
import copy
import fcntl
import json
from pathlib import Path
import re
import sys
import zipfile

try:
    import run_signed_races_v2 as races
except ModuleNotFoundError:
    from scripts.security import run_signed_races_v2 as races

require, digest, read_json, json_bytes = races.require, races.digest, races.read_json, races.json_bytes
FAILED_ARCHIVE_SHA = "7f170eade5989a278b80827722146a4de05750ee237ace946c8b898a823f57fc"
OLD_RUNNER_SHA = "da67888682c9d8a25d1ccb03381b6e37aecc08bd38334e4e94f68a923178eec2"
OLD_CLIENT_SHA = "b89089f03b3a37ed7a04284af3db36ba4438836fce60beeb0dc25e4073471e3f"
FIRST = "01-access_first-01"


def protobuf_fields(raw):
    require(isinstance(raw, bytes) and len(raw) <= 2 * 1024**2, "BOUNDED_PROTOBUF_REQUIRED")
    index = 0
    def varint():
        nonlocal index
        value = shift = 0
        while index < len(raw) and shift < 70:
            byte = raw[index]; index += 1; value |= (byte & 127) << shift
            if byte < 128: return value
            shift += 7
        raise races.preparation.PreparationError("INVALID_PROTOBUF_VARINT")
    result = {}
    while index < len(raw):
        tag = varint(); field, kind = tag >> 3, tag & 7
        require(field > 0, "INVALID_PROTOBUF_FIELD")
        if kind == 0: value = varint()
        else:
            require(kind in (1, 2, 5), "UNSUPPORTED_PROTOBUF_WIRE_TYPE")
            size = varint() if kind == 2 else {1: 8, 5: 4}[kind]
            require(index + size <= len(raw), "TRUNCATED_PROTOBUF_FIELD")
            value = raw[index:index + size]; index += size
        result.setdefault(field, []).append(value)
    return result


def wire_receipt(candidate):
    raw = base64.b64decode(candidate["envelopeBase64"], validate=True)
    # Envelope -> Payload -> Transaction -> TransactionAction ->
    # ChaincodeActionPayload -> EndorsedAction -> ResponsePayload ->
    # ChaincodeAction -> Response -> exact receipt JSON payload.
    try:
        for number in (1, 2, 1, 2, 2, 1, 2, 3, 3): raw = protobuf_fields(raw)[number][0]
    except (KeyError, IndexError, TypeError) as e:
        raise races.preparation.PreparationError("CANDIDATE_RECEIPT_PATH_INVALID") from e
    require(json.loads(raw) == candidate["simulatedReceipt"], "SIGNED_WIRE_AND_RECEIPT_PROJECTION_DIFFER")
    return raw


def review_archive(path, expected):
    raw = path.read_bytes()
    require(expected == FAILED_ARCHIVE_SHA and digest(raw) == expected, "REVIEWED_FAILED_ARCHIVE_DIGEST_REQUIRED")
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        require(len(names) == len(set(names)) == 10 and sum(i.file_size for i in z.infolist()) < 8 * 1024**2
            and all(not n.startswith("/") and ".." not in Path(n).parts and len(Path(n).parts) == 2 for n in names)
            and z.testzip() is None, "REVIEWED_CLOSED_ARCHIVE_REQUIRED")
        prefix = names[0].split("/")[0] + "/"
        require(all(n.startswith(prefix) for n in names), "ONE_ARCHIVE_ROOT_REQUIRED")
        manifest = [n for n in names if "/MANIFEST-" in n]
        require(len(manifest) == 1, "ONE_ORIGINAL_MANIFEST_REQUIRED")
        covered = set()
        for line in z.read(manifest[0]).decode().splitlines():
            sha, name = line.split("  ", 1)
            require(name not in covered and prefix + name in names and digest(z.read(prefix + name)) == sha,
                    "FAILED_ARCHIVE_MANIFEST_MISMATCH")
            covered.add(name)
        require({prefix + name for name in covered} == set(names) - set(manifest), "FAILED_ARCHIVE_UNCOVERED_FILE")
        summaries = [n for n in names if "/SUMMARY-" in n]
        require(len(summaries) == 1, "ONE_FAILED_SUMMARY_REQUIRED")
        summary = json.loads(z.read(summaries[0]))
        require(summary.get("schema") == races.SCHEMA and summary.get("result") == "INCOMPLETE"
            and summary.get("error") == "COMMAND_FAILED:native-submit" and summary.get("completedTrials") == 0
            and summary.get("observedCommittedReceipts") == 11 and summary.get("runnerSHA256") == OLD_RUNNER_SHA
            and summary.get("clientSHA256") == OLD_CLIENT_SHA and set(summary.get("trials", {})) == {FIRST},
            "REVIEWED_BEFORE_BROADCAST_FAILURE_REQUIRED")
        trial = summary["trials"][FIRST]
        require(set(trial.get("httpCases", {})) == {"setup"} and set(trial.get("candidates", {})) == {"access", "revoke"}
            and set(trial.get("candidateCases", {})) == {"access", "revoke"}
            and set(trial.get("broadcastIntents", {})) == {"access"}
            and not trial.get("statuses") and not trial.get("broadcastReplies") and not trial.get("complete"),
            "REVIEWED_FIRST_TRIAL_STATE_REQUIRED")
        setup = trial["httpCases"]["setup"]
        require(setup.get("receipt", {}).get("policyVersion") == "4" and setup.get("response", {}).get("httpStatus") == 200,
                "ORIGINAL_COMMITTED_SETUP_REQUIRED")
        policy = json.loads(setup["receipt"]["policySnapshotJSON"])
        require(policy["version"] == 4 and policy["enabled"] is True, "ACTIVE_SETUP_V4_REQUIRED")
        require(trial["broadcastIntents"]["access"]["txIds"] == [trial["candidates"]["access"]["txId"]], "OLD_INTENT_CHANGED")
        evidence = []
        for name, candidate in trial["candidates"].items():
            require(json.loads(z.read(prefix + FIRST + "-" + name + "-candidate.json")) == candidate, "ORIGINAL_CANDIDATE_CHANGED")
            wire = wire_receipt(candidate)
            encoded = json.dumps(candidate["simulatedReceipt"]).encode()
            require(wire != encoded, "CHARACTERIZED_JSON_BYTE_MISMATCH_REQUIRED")
            evidence.append({"candidate": name, "txId": candidate["txId"], "receiptId": candidate["simulatedReceipt"]["id"],
                "signedWireReceiptSHA256": digest(wire), "pythonReencodedSHA256": digest(encoded),
                "sameJSONValue": True, "sameBytes": False})
        require(trial["candidates"]["access"]["policyRead"] == trial["candidates"]["revoke"]["policyRead"]
            and trial["candidates"]["access"]["policyRead"] == {"block": 58298, "transactionIndex": 0,
                "key": "consent:" + setup["receipt"]["patientPseudoId"]}, "REVIEWED_SHARED_POLICY_READ_REQUIRED")
        return summary, evidence, raw


READ_ONLY = r'''
import base64,json,re,subprocess,sys
from app.clients.fabric import fabric_client
from app.core.config import settings
v=json.load(sys.stdin)
out={"peers":{},"patient":v["patient"]}
for name,port,org in PEERS_LITERAL:
    ca=f"{settings.FABRIC_CRYPTO_BASE}/peerOrganizations/org{org}.example.com/peers/{name}/tls/ca.crt"
    env=fabric_client._peer_env(peer_address=f"{name}:{port}",peer_tls_cert=ca)
    env["CORE_PEER_LOCALMSPID"]=f"Org{org}MSP"
    if org!=1:env["CORE_PEER_MSPCONFIGPATH"]=f"{settings.FABRIC_CRYPTO_BASE}/peerOrganizations/org{org}.example.com/users/Admin@org{org}.example.com/msp"
    def height():
        p=subprocess.run(["peer","channel","getinfo","-c","mychannel"],env=env,capture_output=True,text=True,timeout=45)
        if p.returncode or not p.stdout.startswith("Blockchain info: "):raise RuntimeError("READ_ONLY_HEIGHT_QUERY_FAILED:"+name)
        return json.loads(p.stdout[len("Blockchain info: "):])["height"]
    row={"heightBefore":height(),"transactions":{}}
    for tx in v["txIds"]:
        command=["peer","chaincode","query","-C","mychannel","-n","qscc","-c",json.dumps({"Args":["GetTransactionByID","mychannel",tx]}),"--hex"]
        p=subprocess.run(command,env=env,capture_output=True,timeout=45)
        error=p.stderr.decode("utf-8",errors="replace")
        missing=bool(p.returncode and tx in error and re.search(r"not found|notfound|no such transaction",error,re.I))
        row["transactions"][tx]={"returnCode":p.returncode,"classification":"NOT_FOUND_QUERY" if missing else ("FOUND" if p.returncode==0 else "QUERY_ERROR"),
            "stdoutBase64":base64.b64encode(p.stdout).decode(),"stderr":error[-6000:]}
    command=["peer","chaincode","query","-C","mychannel","-n","receipts","-c",json.dumps({"Args":["GetPatientTimeline",v["patient"]]}),"--hex"]
    p=subprocess.run(command,env=env,capture_output=True,timeout=45)
    if p.returncode or re.fullmatch(rb"(?:[0-9a-f]{2})+\n?",p.stdout) is None:raise RuntimeError("READ_ONLY_TIMELINE_QUERY_FAILED:"+name)
    raw=bytes.fromhex(p.stdout.decode("ascii").removesuffix("\n"))
    row.update(receipts=json.loads(raw),timelineHexStdoutBase64=base64.b64encode(p.stdout).decode(),heightAfter=height())
    out["peers"][name]=row
print(json.dumps(out,separators=(",",":")))
'''.replace("PEERS_LITERAL", repr(races.preparation.PEERS))


def validate_read_only(packet, expected, txids):
    names = {p[0] for p in races.preparation.PEERS}
    require(set(packet.get("peers", {})) == names, "SEVEN_READ_ONLY_PEER_CHECKS_REQUIRED")
    for name, row in packet["peers"].items():
        require(row.get("heightBefore") == row.get("heightAfter") == 58299, "REVIEWED_LEDGER_HEIGHT_CHANGED:" + name)
        require(set(row.get("transactions", {})) == set(txids) and all(v.get("classification") == "NOT_FOUND_QUERY"
            and v.get("returnCode") != 0 for v in row["transactions"].values()), "OLD_CANDIDATE_PRESENT_OR_QUERY_UNRESOLVED:" + name)
        require(all(tx in row["transactions"][tx].get("stderr", "") and re.search(r"not found|notfound|no such transaction",
            row["transactions"][tx]["stderr"], re.I) for tx in txids), "EXPLICIT_TRANSACTION_NOT_FOUND_RESPONSE_REQUIRED:" + name)
        rows = row.get("receipts", [])
        require(len(rows) == len(expected) == 11 and {r["id"]: r for r in rows} == expected,
                "REVIEWED_SETUP_HISTORY_CHANGED:" + name)
        encoded = base64.b64decode(row["timelineHexStdoutBase64"], validate=True)
        require(re.fullmatch(rb"(?:[0-9a-f]{2})+\n?", encoded) is not None
            and json.loads(bytes.fromhex(encoded.decode().removesuffix("\n"))) == rows, "TIMELINE_WIRE_BYTES_DIFFER")


def recovered_trial(original):
    trial = copy.deepcopy(original)
    for key in ("candidateCases", "candidates", "broadcastIntents", "statuses"): trial[key] = {}
    trial.pop("broadcastReplies", None); trial.pop("complete", None)
    trial["preservedSetupFromFailedArchive"] = FAILED_ARCHIVE_SHA
    return trial


def prepare_recovery(run, failed_path, failed_sha):
    summary, analysis, archive = review_archive(failed_path, failed_sha)
    require(summary["activationSHA256"] == run.activation_sha, "FAILED_CAPTURE_ACTIVATION_DIFFERS")
    old_private = run.client_private / ("signed-races-v2-" + run.activation_sha[:12])
    journal_raw = (old_private / "journal.json").read_bytes(); old = json.loads(journal_raw)
    require(old.get("runnerSHA256") == OLD_RUNNER_SHA and old.get("clientSHA256") == OLD_CLIENT_SHA
        and old.get("activationSHA256") == run.activation_sha and old.get("planSHA256") == races.PLAN_SHA256
        and old.get("trials") == summary["trials"] and not old.get("completedArchive"), "ORIGINAL_PRIVATE_JOURNAL_CHANGED")
    logs = sorted((old_private / "logs").glob("*-native-submit.log"))
    require(len(logs) == 1 and logs[0].read_bytes().strip() == b"simulated receipt differs",
            "EXACT_LOCAL_PRE_BROADCAST_JSON_FAILURE_LOG_REQUIRED")
    # This error is returned by validateCandidate before any dial/broadcast in
    # the reviewed OLD_CLIENT_SHA executable. Require live absence as well.
    trial = summary["trials"][FIRST]
    for name, candidate in trial["candidates"].items():
        case = trial["candidateCases"][name]
        races.acceptance.validate_receipt(candidate["simulatedReceipt"], case, run.actors[run.roles[case["signer"]]], run.context)
    setup = trial["httpCases"]["setup"]
    races.acceptance.validate_receipt(setup["receipt"], setup, run.actors[run.roles[setup["signer"]]], run.context)
    until = races.datetime.fromisoformat(setup["receipt"]["validUntil"])
    require(races.acceptance.utcnow() + races.timedelta(hours=2) < until, "PRESERVED_SETUP_VALIDITY_TOO_SHORT_FOR_RECOVERY")
    endpoint = races.os.environ.get("DOCKER_HOST") or json.loads(run.calls.run("docker-context", ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}} "]))
    facts = races.capture.validate_live(run, races.activation.Engine(endpoint))
    txids = [c["txId"] for c in trial["candidates"].values()]
    packet = json.loads(run.calls.run("read-only-retired-candidates-seven-peers", ["docker", "exec", "-i", "eal-api", "python", "-c", READ_ONLY],
        {"patient": run.patient, "txIds": txids}, timeout=1000))
    expected = {**run.baseline_receipts, setup["receipt"]["id"]: setup["receipt"]}
    validate_read_only(packet, expected, txids)
    proof = {"schema": "EAL_JSON_BEFORE_BROADCAST_RECOVERY_V1", "failedArchiveSHA256": failed_sha,
        "originalJournalSHA256": digest(journal_raw), "failureLogSHA256": digest(logs[0].read_bytes()),
        "originalFailure": "simulated receipt differs", "preflight": facts, "readOnlyPeerChecks": packet,
        "jsonBridgeAnalysis": analysis, "retiredCandidateTxIds": txids,
        "retiredReceiptIds": [c["simulatedReceipt"]["id"] for c in trial["candidates"].values()],
        "oldRunnerSHA256": OLD_RUNNER_SHA, "oldClientSHA256": OLD_CLIENT_SHA, "newClientSHA256": run.binary_sha,
        "recoverySHA256": digest(Path(__file__).read_bytes()), "originalCompletedTrials": 0,
        "preservedSetupSubmissions": 1, "newPlannedSubmissions": 119,
        "newBusinessSubmissionsAtRecovery": 0, "result": "RETIRED_BEFORE_BROADCAST"}
    run.public_file("PREVIOUS-INCOMPLETE-CAPTURE.zip", archive)
    run.public_file("RECOVERY-PROOF.json", json_bytes(proof))
    run.state["trials"][FIRST] = recovered_trial(trial)
    run.state["recovery"] = {k: v for k, v in proof.items() if k not in {"preflight", "readOnlyPeerChecks", "jsonBridgeAnalysis"}}
    run.state["recovery"]["proofSHA256"] = digest(json_bytes(proof))
    run.save()
    run.event({"stage": "reviewed-pre-broadcast-recovery", "retiredTxIds": txids,
        "preservedCommittedSetup": setup["receipt"]["id"], "newBusinessSubmissions": 0})
    print("RECOVERY_PREFLIGHT=PASS|OLD_CANDIDATES_ABSENT=7/7|SETUP_V4_PRESERVED=YES", flush=True)


class RecoveredRace(races.Race):
    def make_case(self, *args, **kwargs):
        case = super().make_case(*args, **kwargs)
        require(case["receiptId"] not in self.state.get("recovery", {}).get("retiredReceiptIds", []), "RETIRED_SIGNED_INTENT_MUST_NOT_BE_REUSED")
        return case


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--activation-report", type=Path, required=True); p.add_argument("--activation-sha256", required=True)
    p.add_argument("--client-binary", type=Path, required=True); p.add_argument("--client-sha256", required=True)
    p.add_argument("--failed-archive", type=Path, required=True); p.add_argument("--failed-sha256", required=True)
    args = p.parse_args()
    require(args.failed_sha256 == FAILED_ARCHIVE_SHA and args.client_sha256 != OLD_CLIENT_SHA, "REVIEWED_FAILURE_AND_FIXED_CLIENT_REQUIRED")
    run = RecoveredRace(args.activation_report, args.activation_sha256, args.client_binary, args.client_sha256,
        campaign="signed-races-v2-json-recovery")
    old_private = run.client_private / ("signed-races-v2-" + run.activation_sha[:12])
    with (run.private / "run.lock").open("a") as lock, (old_private / "run.lock").open("a") as old_lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB); fcntl.flock(old_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e: raise races.preparation.PreparationError("ANOTHER_ORIGINAL_OR_RECOVERY_RUN_IS_ACTIVE") from e
        if run.state.get("completedArchive"):
            value = run.state["completedArchive"]
            require(digest(Path(value["path"]).read_bytes()) == value["sha256"], "COMPLETED_ARCHIVE_CHANGED_OR_MISSING")
            print("SIGNED_RACE_CAPTURE=ALREADY_COMPLETE\nZIP_READY=" + value["path"], flush=True); return 0
        print("CAMPAIGN_DIR=" + str(run.public), flush=True)
        failure = None
        try:
            if not run.state.get("recovery"): prepare_recovery(run, args.failed_archive, args.failed_sha256)
            else:
                recovery = run.state["recovery"]
                require(recovery.get("failedArchiveSHA256") == FAILED_ARCHIVE_SHA
                    and recovery.get("recoverySHA256") == digest(Path(__file__).read_bytes())
                    and digest((run.public / "RECOVERY-PROOF.json").read_bytes()) == recovery["proofSHA256"], "PRESERVED_RECOVERY_PROOF_CHANGED")
            print("PLANNED_TRIALS=30|TOTAL_SUBMISSIONS=120|PRESERVED_SETUP=1|NEW_PLANNED_SUBMISSIONS=119", flush=True)
            run.execute()
        except BaseException as e: failure = str(e) if isinstance(e, races.preparation.PreparationError) else type(e).__name__
        return run.finish(failure)


if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:
        print("ERROR=" + (str(e) if isinstance(e, races.preparation.PreparationError) else type(e).__name__), flush=True); sys.exit(1)
