#!/usr/bin/env python3
"""Collect the missing ledger window of a completed 318a648 acceptance matrix.

This helper has no HTTP or signing operations. It leaves the original runner,
business-case journal, deployed source, containers and previous archives intact.
Run the unchanged acceptance command afterwards to validate/package the window.
"""
import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import sys

try:
    import accept_signed_workflows_v2 as acceptance
except ModuleNotFoundError:
    from scripts.security import accept_signed_workflows_v2 as acceptance

activation = acceptance.activation
require, digest = acceptance.require, acceptance.digest
RUNNER_SHA256 = "861204425d3535e6243e620cc58a57e6e019a0df34e779f322fc160e4e04dcb1"
CAPTURE_PATH = "/app-root/scripts/security/capture_evidence_window.py"

# Both the missing application root and the CLI wire representation are fixed
# only in this read-only subprocess. Fabric v2.5.4's --raw prints Go []byte
# notation; --hex has an unambiguous representation for JSON AND protobuf bytes.
BOOTSTRAP = r'''
import base64,hashlib,json,re,runpy,subprocess,sys
from pathlib import Path
from types import SimpleNamespace
path,expected,app_root,first,last,patient=sys.argv[1:]
raw=Path(path).read_bytes()
if hashlib.sha256(raw).hexdigest()!=expected:
    raise RuntimeError("FROZEN_CAPTURE_HELPER_CHANGED")
sys.path.insert(0,app_root)
namespace=runpy.run_path(path,run_name="eal_frozen_capture")
wire=[]
def query_hex(command,**kwargs):
    if command[:3]!=["peer","chaincode","query"] or command[-1:]!=["--raw"] or command.count("--raw")!=1:
        raise RuntimeError("ONLY_FROZEN_READ_ONLY_QUERIES_ALLOWED")
    channel=command[command.index("-C")+1]
    chaincode=command[command.index("-n")+1]
    args=json.loads(command[command.index("-c")+1])["Args"]
    valid=(chaincode=="qscc" and len(args)==3 and args[:2]==["GetBlockByNumber",channel]
           and args[2] in {str(n) for n in range(int(first),int(last)+1)})
    valid=valid or (chaincode=="receipts" and args==["GetPatientTimeline",patient])
    if channel!="mychannel" or not valid:
        raise RuntimeError("QUERY_OUTSIDE_REVIEWED_CAPTURE_WINDOW")
    result=subprocess.run(command[:-1]+["--hex"],**kwargs)
    if result.returncode:
        print("QUERY_ERROR="+chaincode+"|"+str(args),file=sys.stderr)
        print(result.stderr.decode("utf-8",errors="replace")[-8000:],file=sys.stderr)
        return result
    encoded=result.stdout
    if not isinstance(encoded,bytes) or re.fullmatch(rb"(?:[0-9a-f]{2})+\n?",encoded) is None:
        print("QUERY_WIRE_PREFIX="+repr(encoded[:160]),file=sys.stderr)
        raise RuntimeError("NONCANONICAL_HEX_QUERY_OUTPUT")
    payload=bytes.fromhex(encoded.decode("ascii").removesuffix("\n"))
    address=kwargs["env"]["CORE_PEER_ADDRESS"]
    wire.append({"peer":address.split(":")[0],"peerAddress":address,"chaincode":chaincode,"arguments":args,
        "encoding":"peer-query-hex","stdoutBase64":base64.b64encode(encoded).decode(),
        "stdoutSHA256":hashlib.sha256(encoded).hexdigest(),"stderrSHA256":hashlib.sha256(result.stderr).hexdigest(),
        "payloadSHA256":hashlib.sha256(payload).hexdigest(),"payloadBytes":len(payload)})
    return subprocess.CompletedProcess(result.args,result.returncode,payload,result.stderr)
# Replace only the frozen helper's subprocess reference. Application modules
# and the real subprocess module are not monkey-patched.
namespace["inside"].__globals__["subprocess"]=SimpleNamespace(PIPE=subprocess.PIPE,run=query_hex)
capture=namespace["inside"](int(first),int(last),[patient])
print(json.dumps({"schema":"EAL_HEX_CAPTURE_RECOVERY_V1","capture":capture,"wireObservations":wire},separators=(",",":")))
'''


def validate_matrix(run):
    cases = run.state["cases"]
    require(set(cases) == {name for name, _ in acceptance.PLAN}
        and all(cases[name].get("kind") == kind and cases[name].get("passed") is True
                and not cases[name].get("failed") for name, kind in acceptance.PLAN),
        "ALL_ORIGINAL_TWENTY_CASES_MUST_ALREADY_HAVE_PASSED")
    expected = run.expected_receipts()
    first, last = run.state.get("firstBlock"), run.state.get("lastBlock")
    require(len(expected) == 10 and type(first) is int and type(last) is int
        and 0 <= first <= last and last - first < 500, "ORIGINAL_BOUNDED_WINDOW_REQUIRED")
    run.records()  # A truncated observation journal must still stop recovery.
    return expected, first, last


def validate_live(run, engine):
    journal = acceptance.read_json(Path(run.activation["privateStateDirectory"]) / "journal.json")
    require(journal.get("activated") is True and journal.get("definitionConfirmed") is True
        and journal.get("preparationSHA256") == run.activation["preparationSHA256"], "ACTIVATION_JOURNAL_NOT_CONFIRMED")
    for role in ("api", "ui"):
        container = engine.inspect("eal-" + role)
        require(container["Id"] == journal["objects"][role]
            and container["Image"] == run.activation["images"][role]["id"]
            and container["State"]["Running"], "ACTIVATED_IMAGE_CHANGED_OR_STOPPED:" + role)
    facts = run.probe("preflight")
    names, package = {p[0] for p in acceptance.preparation.PEERS}, run.activation["packageId"]
    require(set(facts["definitions"]) == names and all(activation.definition_matches(v, 11)
        and all(v.get("approvals", {}).get(m) is True for m in acceptance.preparation.MSPS)
        for v in facts["definitions"].values()), "SEVEN_PEER_DEFINITION_CHANGED")
    require(set(facts["installed"]) == names and all(package in [r["package_id"] for r in v.get("installed_chaincodes", [])]
        for v in facts["installed"].values()) and set(facts["approved"]) == set(acceptance.preparation.MSPS)
        and all(activation.definition_matches(v, 11) and activation.package_ids(v.get("source", {})) == [package]
                for v in facts["approved"].values()), "TARGET_PACKAGE_BINDING_CHANGED")
    pinned = run.prepared["deployment"]
    require(all(facts.get(k) == pinned[k] for k in ("gatewayMSP", "gatewayCertificateSHA256", "peerBinarySHA256"))
        and facts["registrySHA256"] == run.activation["registrySHA256"] and facts["profileVersion"] == run.profile
        and facts["channel"] == "mychannel" and facts["chaincode"] == "receipts", "ACTIVATED_IDENTITY_OR_PROTOCOL_CHANGED")
    require(set(facts["heights"]) == names
        and all(type(h) is int and h > run.state["lastBlock"] for h in facts["heights"].values()), "ORIGINAL_WINDOW_NOT_AVAILABLE_ON_SEVEN_PEERS")
    return facts


def validate_window(value, expected, first, last):
    names = {p[0] for p in acceptance.preparation.PEERS}
    require(isinstance(value, dict) and value.get("schema") == "EAL_LEDGER_WINDOW_V2"
        and set(value.get("peerBlocks", {})) == names and set(value.get("exports", {})) == names,
        "SEVEN_PEER_CAPTURE_REQUIRED")
    for name in sorted(names):
        blocks, receipts = value["peerBlocks"][name], value["exports"][name]
        require([b["number"] for b in blocks] == list(range(first, last + 1))
            and blocks == value.get("blocks") and len(receipts) == 10
            and {r["id"]: r for r in receipts} == expected, "CAPTURE_OR_EXPORT_DISAGREEMENT:" + name)


def validate_wire(value, observations, first, last, patient):
    """Check each exact CLI stdout against its decoded export or protobuf bytes."""
    endpoints = {name: f"{name}:{port}" for name, port, _ in acceptance.preparation.PEERS}
    expected = {(name, "block", n) for name in endpoints for n in range(first, last + 1)}
    expected |= {(name, "timeline", patient) for name in endpoints}
    seen = set()
    for row in observations:
        name, args = row["peer"], row["arguments"]
        require(name in endpoints and row.get("peerAddress") == endpoints[name]
            and row.get("encoding") == "peer-query-hex", "UNEXPECTED_WIRE_QUERY_SOURCE")
        encoded = base64.b64decode(row["stdoutBase64"], validate=True)
        require(base64.b64encode(encoded).decode() == row["stdoutBase64"]
            and digest(encoded) == row["stdoutSHA256"]
            and re.fullmatch(rb"(?:[0-9a-f]{2})+\n?", encoded) is not None, "INVALID_HEX_WIRE_EVIDENCE")
        payload = bytes.fromhex(encoded.decode("ascii").removesuffix("\n"))
        require(digest(payload) == row["payloadSHA256"] and type(row["payloadBytes"]) is int
            and len(payload) == row["payloadBytes"], "DECODED_WIRE_DIGEST_MISMATCH")
        if row["chaincode"] == "qscc" and len(args) == 3 and args[:2] == ["GetBlockByNumber", "mychannel"]:
            number = int(args[2])
            key = (name, "block", number)
            require(key in expected and args[2] == str(number), "UNEXPECTED_BLOCK_WIRE_QUERY")
            block = value["peerBlocks"][name][number - first]
            require(payload == base64.b64decode(block["protobufBase64"], validate=True), "NATIVE_BLOCK_WIRE_BYTES_DIFFER")
        else:
            key = (name, "timeline", patient)
            require(row["chaincode"] == "receipts" and args == ["GetPatientTimeline", patient]
                and json.loads(payload) == value["exports"][name], "TIMELINE_WIRE_EXPORT_DIFFERS")
        require(key not in seen, "DUPLICATE_WIRE_QUERY")
        seen.add(key)
    require(seen == expected, "COMPLETE_SEVEN_PEER_WIRE_EVIDENCE_REQUIRED")


def collect(run, engine=None):
    expected, first, last = validate_matrix(run)
    if engine is None:
        endpoint = os.environ.get("DOCKER_HOST") or json.loads(run.calls.run(
            "docker-context", ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}} "]))
        engine = activation.Engine(endpoint)
    facts = validate_live(run, engine)
    previous = sorted(run.calls.directory.glob("*-capture-seven-peers*.log"))
    require(any(b"ModuleNotFoundError: No module named 'app'" in p.read_bytes() for p in previous),
        "REVIEWED_IMPORT_FAILURE_LOG_REQUIRED")
    source_sha = digest(Path(__file__).read_bytes())
    run.public_file("capture-recovery-" + source_sha[:12] + ".py", Path(__file__).read_bytes())
    manifest = run.prepared["source"]["files"]
    frozen_sha = next(v["sha256"] for v in manifest if v["path"] == "scripts/security/capture_evidence_window.py")
    metadata = {"schema": "EAL_CAPTURE_WIRE_RECOVERY_V2", "activationSHA256": run.activation_sha,
        "originalRunnerSHA256": RUNNER_SHA256, "recoverySHA256": source_sha,
        "bootstrapSHA256": digest(BOOTSTRAP.encode()), "frozenCaptureSHA256": frozen_sha,
        "firstBlock": first, "lastBlock": last, "patientPseudoId": run.patient,
        "originalFailure": "ModuleNotFoundError: No module named 'app'",
        "characterizedWireFailure": "Legacy --raw formats []byte as a decimal list rather than native payload bytes",
        "captureTransport": "Frozen bounded collector with a query-only --hex decoding adapter",
        "businessCaseJournalSHA256": digest(acceptance.json_bytes(run.state["cases"])),
        "previousCaptureLogs": [{"name": p.name, "sha256": digest(p.read_bytes())} for p in previous],
        "preflight": facts, "newBusinessHTTPPosts": 0, "servicesChanged": False,
        "nativeVerifier": "PENDING_INDEPENDENT_RAW_ARCHIVE_REVIEW"}
    run.public_file("CAPTURE-RECOVERY-INTENT-" + run.execution + ".json", acceptance.json_bytes(metadata))
    try:
        output = run.calls.run("capture-seven-peers-with-hex", ["docker", "exec", "eal-api", "python", "-c", BOOTSTRAP,
            CAPTURE_PATH, frozen_sha, "/app", str(first), str(last), run.patient], timeout=600)
        lines = [line for line in output.splitlines() if line.startswith("{")]
        require(len(lines) == 1, "CAPTURE_JSON_NOT_UNIQUE")
        packet = json.loads(lines[0])
        require(packet.get("schema") == "EAL_HEX_CAPTURE_RECOVERY_V1", "HEX_CAPTURE_PROTOCOL_REQUIRED")
        value, observations = packet["capture"], packet["wireObservations"]
        wire_name = "capture-wire-hex-" + run.execution + ".json"
        wire_raw = acceptance.json_bytes(observations)
        run.public_file(wire_name, wire_raw)
        metadata.update(wireObservationsFile=wire_name, wireObservationsSHA256=digest(wire_raw))
        validate_window(value, expected, first, last)
        validate_wire(value, observations, first, last, run.patient)
        raw = json.dumps(value, separators=(",", ":")).encode()
        run.public_file("ledger-window.json", raw)
    except BaseException as error:
        metadata.update(result="INCOMPLETE", error=str(error) if isinstance(error, acceptance.preparation.PreparationError) else type(error).__name__)
        raise
    else:
        metadata.update(result="COLLECTED", captureSHA256=digest(raw))
    finally:
        run.public_file("CAPTURE-RECOVERY-" + run.execution + ".json", acceptance.json_bytes(metadata))
    print("CAPTURE_RECOVERY=COLLECTED|NEW_BUSINESS_POSTS=0", flush=True)
    print("NEXT_ACTION=RESUME_UNCHANGED_ACCEPTANCE_FOR_VALIDATION_AND_ARCHIVE", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--activation-report", type=Path, required=True)
    parser.add_argument("--activation-sha256", required=True)
    args = parser.parse_args()
    require(digest(Path(acceptance.__file__).read_bytes()) == RUNNER_SHA256, "ORIGINAL_ACCEPTANCE_RUNNER_REQUIRED")
    run = acceptance.Acceptance(args.activation_report, args.activation_sha256)
    with (run.private / "run.lock").open("w") as lock:
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error: raise acceptance.preparation.PreparationError("ANOTHER_ACCEPTANCE_IS_RUNNING") from error
        collect(run)


if __name__ == "__main__":
    try: main()
    except Exception as error:
        print("ERROR=" + (str(error) if isinstance(error, acceptance.preparation.PreparationError) else type(error).__name__), flush=True)
        sys.exit(1)
