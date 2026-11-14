#!/usr/bin/env python3
"""Collect the missing ledger window of a completed 318a648 acceptance matrix.

This helper has no HTTP or signing operations. It leaves the original runner,
business-case journal, deployed source, containers and previous archives intact.
Run the unchanged acceptance command afterwards to validate/package the window.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import sys

try:
    import accept_signed_workflows_v2 as acceptance
except ModuleNotFoundError:
    from scripts.security import accept_signed_workflows_v2 as acceptance

activation = acceptance.activation
require, digest = acceptance.require, acceptance.digest
RUNNER_SHA256 = "861204425d3535e6243e620cc58a57e6e019a0df34e779f322fc160e4e04dcb1"
CAPTURE_PATH = "/app-root/scripts/security/capture_evidence_window.py"

# Running a file normally places its own directory, rather than /app, at the
# front of sys.path. Execute the exact frozen helper with the image's app root
# explicitly available. No module or persistent environment file is changed.
BOOTSTRAP = r'''
import hashlib,runpy,sys
from pathlib import Path
path,expected,app_root,first,last,patient=sys.argv[1:]
raw=Path(path).read_bytes()
if hashlib.sha256(raw).hexdigest()!=expected:
    raise RuntimeError("FROZEN_CAPTURE_HELPER_CHANGED")
sys.path.insert(0,app_root)
sys.argv=[path,"--inside-container","--first",first,"--last",last,"--patient",patient]
runpy.run_path(path,run_name="__main__")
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


def collect(run, engine=None):
    expected, first, last = validate_matrix(run)
    if engine is None:
        endpoint = os.environ.get("DOCKER_HOST") or json.loads(run.calls.run(
            "docker-context", ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}} "]))
        engine = activation.Engine(endpoint)
    facts = validate_live(run, engine)
    previous = sorted(run.calls.directory.glob("*-capture-seven-peers.log"))
    require(any(b"ModuleNotFoundError: No module named 'app'" in p.read_bytes() for p in previous),
        "REVIEWED_IMPORT_FAILURE_LOG_REQUIRED")
    source_sha = digest(Path(__file__).read_bytes())
    run.public_file("capture-recovery-" + source_sha[:12] + ".py", Path(__file__).read_bytes())
    manifest = run.prepared["source"]["files"]
    frozen_sha = next(v["sha256"] for v in manifest if v["path"] == "scripts/security/capture_evidence_window.py")
    metadata = {"schema": "EAL_CAPTURE_IMPORT_RECOVERY_V1", "activationSHA256": run.activation_sha,
        "originalRunnerSHA256": RUNNER_SHA256, "recoverySHA256": source_sha,
        "bootstrapSHA256": digest(BOOTSTRAP.encode()), "frozenCaptureSHA256": frozen_sha,
        "firstBlock": first, "lastBlock": last, "patientPseudoId": run.patient,
        "originalFailure": "ModuleNotFoundError: No module named 'app'",
        "businessCaseJournalSHA256": digest(acceptance.json_bytes(run.state["cases"])),
        "previousCaptureLogs": [{"name": p.name, "sha256": digest(p.read_bytes())} for p in previous],
        "preflight": facts, "newBusinessHTTPPosts": 0, "servicesChanged": False,
        "nativeVerifier": "PENDING_INDEPENDENT_RAW_ARCHIVE_REVIEW"}
    run.public_file("CAPTURE-RECOVERY-INTENT-" + run.execution + ".json", acceptance.json_bytes(metadata))
    destination = run.public / "ledger-window.json"
    try:
        if destination.exists():
            raw = destination.read_bytes()
        else:
            output = run.calls.run("capture-seven-peers-with-app-root", ["docker", "exec", "eal-api", "python", "-c", BOOTSTRAP,
                CAPTURE_PATH, frozen_sha, "/app", str(first), str(last), run.patient], timeout=600)
            lines = [line for line in output.splitlines() if line.startswith("{")]
            require(len(lines) == 1, "CAPTURE_JSON_NOT_UNIQUE")
            raw = lines[0].encode()
        validate_window(json.loads(raw), expected, first, last)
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
