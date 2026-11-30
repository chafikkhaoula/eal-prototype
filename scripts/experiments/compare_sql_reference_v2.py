#!/usr/bin/env python3
"""Replay a reviewed public v2 acceptance archive into isolated SQLite.

This is offline functional agreement using recorded proposal times and a seeded
publication. It is not an online SQL/Fabric latency or publication comparison.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import sqlite3
import sys
import zipfile

try:
    from sql_reference_v2 import SQLReference, Rejected, projection, sha, strict_json
except ModuleNotFoundError:
    from scripts.experiments.sql_reference_v2 import SQLReference, Rejected, projection, sha, strict_json

ROUTES = {"/consent": "CONSENT_UPSERT", "/consent/revoke": "CONSENT_REVOKE", "/access-request": "ACCESS_EVALUATE"}


def require(condition, message):
    if not condition: raise ValueError(message)


def read_evidence(path, expected_hash, audit_path, audit_hash):
    raw = path.read_bytes(); require(sha(raw) == expected_hash, "REVIEWED_ARCHIVE_DIGEST_MISMATCH")
    audit_raw = audit_path.read_bytes(); require(sha(audit_raw) == audit_hash, "NATIVE_AUDIT_REPORT_DIGEST_MISMATCH")
    audit = strict_json(audit_raw)
    with zipfile.ZipFile(path) as z:
        entries = z.infolist();names = [e.filename for e in entries]
        require(len(names) == len(set(names)) and 0 < len(names) <= 100 and sum(e.file_size for e in entries) <= 32 * 1024**2, "BOUNDED_UNIQUE_ARCHIVE_REQUIRED")
        require(all(not PurePosixPath(n).is_absolute() and ".." not in PurePosixPath(n).parts and len(PurePosixPath(n).parts) == 2 for n in names), "UNSAFE_ARCHIVE_PATH")
        require(len({PurePosixPath(n).parts[0] for n in names}) == 1 and z.testzip() is None, "ARCHIVE_LAYOUT_OR_CRC_ERROR")
        files = {PurePosixPath(n).name: z.read(n) for n in names}
    manifests = [n for n in files if n.startswith("MANIFEST-") and n.endswith(".sha256")]
    require(len(manifests) == 1, "ONE_FINAL_MANIFEST_REQUIRED")
    checked = []
    for row in files[manifests[0]].decode().splitlines():
        digest, name = row.split("  ", 1)
        require(name in files and sha(files[name]) == digest, "MANIFEST_MISMATCH:" + name);checked.append(name)
    require(len(checked) == len(set(checked)) and set(checked) == set(files) - set(manifests), "MANIFEST_COVERAGE_MISMATCH")
    summaries = sorted(n for n in files if n.startswith("SUMMARY-") and n.endswith(".json"))
    require(bool(summaries), "ACCEPTANCE_SUMMARY_REQUIRED")
    summary = strict_json(files[summaries[-1]])
    require(summary.get("result") == "PASS" and summary.get("completedCases") == 20
        and summary.get("observedDistinctCommittedReceipts") == 10 and summary.get("reconciledCases") == 0,
        "COMPLETED_UNRECONCILED_TWENTY_CASE_ARCHIVE_REQUIRED")
    kinds = [c["kind"] for c in summary["cases"].values()]
    require({k:kinds.count(k) for k in set(kinds)} == {"publication":1,"positive":9,"replay":1,"negative":9}, "EXACT_DECLARED_CASE_MATRIX_REQUIRED")
    require(audit.get("schema") == "EAL_V2_AUDIT_REPORT" and audit.get("result") == "PASS"
        and audit.get("captureSHA256") == sha(files["ledger-window.json"])
        and audit.get("registrySHA256") == sha(files["actors.json"]), "PASS_NATIVE_AUDIT_FOR_EXACT_INPUTS_REQUIRED")
    captured = strict_json(files["ledger-window.json"])
    exports = list(captured["exports"].values())
    require(len(exports) == 7 and all(rows == exports[0] for rows in exports), "SEVEN_EXACT_SOURCE_EXPORTS_REQUIRED")
    receipts = {r["id"]:r for r in exports[0]}
    require(len(receipts) == len(exports[0]) == 10 and all(c["receipt"] == receipts.get(c["receipt"]["id"])
        for c in summary["cases"].values() if c["kind"] in {"publication","positive","replay"}), "CASE_RECEIPT_DIFFERS_FROM_AUDITED_SOURCE_EXPORT")
    activation = strict_json(files["activation-report.json"])
    require(sha(files["activation-report.json"]) == summary["activationSHA256"]
        and sha(files["preparation-report.json"]) == activation["preparationSHA256"]
        and sha(files["actors.json"]) == activation["registrySHA256"], "ACTIVATION_OR_ENROLLMENT_BINDING_MISMATCH")
    observations = [strict_json(row) for row in files["OBSERVATIONS.jsonl"].splitlines()]
    intents = [r for r in observations if r.get("stage") == "intent"]
    require(len(intents) == 20 and len({r["case"] for r in intents}) == 20
        and {r["case"] for r in intents} == set(summary["cases"]), "EXACT_ORIGINAL_CASE_ORDER_REQUIRED")
    require(all(r["request"]["payload"] == summary["cases"][r["case"]]["payload"] for r in intents), "SIGNED_INTENT_TRANSCRIPT_MISMATCH")
    history = audit["reference"]["history"]
    ids = [summary["cases"][r["case"]]["receipt"]["id"] for r in intents if summary["cases"][r["case"]]["kind"] == "positive"]
    require(ids == [h["receiptId"] for h in history] and all(h["validationStatus"] == "VALID" and h["appliedToWorldState"] is True for h in history), "NATIVE_ORDER_DIFFERS_FROM_REPLAY_ORDER")
    return files, summary, intents


def aliases(registry):
    actors = registry["actors"]; result = {}
    for role in ("Clinician", "ConsentManager", "Auditor", "Admin"):
        rows = [a for a in actors if a["role"] == role]
        require(len(rows) == 1, "SINGLE_ENROLLED_ROLE_REQUIRED:" + role);result[role] = rows[0]["actorId"]
    org = next(a["organization"] for a in actors if a["actorId"] == result["Clinician"])
    for name, same in (("RequesterA", True), ("RequesterB", False)):
        rows = [a for a in actors if a["role"] == "Requester" and (a["organization"] == org) is same]
        require(len(rows) == 1, "TWO_REQUESTER_ORGANIZATIONS_REQUIRED");result[name] = rows[0]["actorId"]
    return result


def replay(files, summary, intents, output):
    moment = [None]
    engine = SQLReference.create(output / "reference.sqlite", files["actors.json"], summary["profileVersion"], lambda: moment[0])
    sessions = aliases(strict_json(files["actors.json"]))
    comparisons = []; error = None
    try:
        for intent in intents:
            name = intent["case"]; case = summary["cases"][name]
            require(case.get("passed") is True, "SOURCE_CASE_NOT_PASSED")
            if case["kind"] == "publication":
                moment[0] = case["receipt"]["txTimestamp"]
                engine.seed_publication(case["receipt"])
                comparisons.append({"case": name, "classification": "TRUSTED_PUBLICATION_SEED_ONLY", "independentPublicationTrial": False})
                continue
            moment[0] = case["receipt"]["txTimestamp"] if case["kind"] == "positive" else intent["at"]
            before = engine.export()
            outcome = {"case": name, "kind": case["kind"], "referenceTime": moment[0], "clockSource": "captured proposal timestamp" if case["kind"] == "positive" else "captured request-intent timestamp"}
            try:
                result = engine.submit(case["payload"], sessions[case["session"]], ROUTES[case["route"]])
                outcome.update(sqlStatus=200, receiptId=result["id"])
            except Rejected as rejected:
                result = None;outcome.update(sqlStatus=rejected.status, sqlCode=rejected.code)
            expected_status = case["response"]["httpStatus"]
            outcome["sourceHTTPStatus"] = expected_status
            outcome["statusAgrees"] = outcome["sqlStatus"] == expected_status
            if case["kind"] == "negative":
                after = engine.export()
                outcome["stateUnchanged"] = before == after
                detail = case["response"].get("body", {}).get("detail")
                source_code = detail.get("code") if isinstance(detail, dict) else None
                outcome["sourceErrorCode"] = source_code
                outcome["errorCodeAgrees"] = source_code is None or outcome.get("sqlCode") == source_code
                outcome["semanticAgreement"] = result is None and outcome["stateUnchanged"] and outcome["errorCodeAgrees"]
            else:
                want = projection(case["receipt"])
                got = projection(result) if result else None
                outcome["semanticAgreement"] = got == want
                if got != want:
                    outcome["fieldDifferences"] = {k: {"sql": got.get(k) if got else None, "fabric": v} for k,v in want.items() if got is None or got.get(k) != v}
            outcome["passed"] = outcome["statusAgrees"] and outcome["semanticAgreement"]
            comparisons.append(outcome)
            with (output / "comparisons.jsonl").open("a") as stream:
                stream.write(json.dumps(outcome, allow_nan=False) + "\n");stream.flush()
                os.fsync(stream.fileno())
            require(outcome["passed"], "SQL_FUNCTIONAL_DIFFERENCE:" + name)
        exported = engine.export()
        require(len(exported["receipts"]) == 10 and exported["consumedNonces"] == 9
            and [h["version"] for h in exported["policyHistory"]] == [1,2,3]
            and exported["currentPolicies"][0]["enabled"] is False, "SQL_FINAL_HISTORY_OR_NONCE_DIFFERENCE")
    except BaseException as failure:
        error = str(failure) if isinstance(failure, (ValueError, Rejected)) else type(failure).__name__
    finally:
        exported = engine.export()
        (output / "sql-export.json").write_text(json.dumps(exported, indent=2) + "\n")
        engine.backup(output / "reference-snapshot.sqlite")
    report = {"schema": "EAL_SQL_FUNCTIONAL_COMPARISON_V1", "result": "PASS" if error is None else "FAIL", "error": error,
        "mode": "OFFLINE_FUNCTIONAL_REPLAY", "clock": "Recorded source timestamps; no elapsed time is measured",
        "signedRequestOutcomesCompared": sum(r.get("passed", False) for r in comparisons), "expectedSignedRequestOutcomes": 19,
        "signedReceiptProjectionsCompared": sum(r.get("passed", False) and r.get("kind") == "positive" for r in comparisons),
        "seededPublications": 1, "sqlRecords": len(exported["receipts"]), "sqlPolicyVersions": [r["version"] for r in exported["policyHistory"]],
        "sqliteVersion": sqlite3.sqlite_version, "journalMode": exported["journalMode"], "synchronous": exported["synchronous"],
        "comparisons": comparisons, "newFabricTransactions": 0, "actorPrivateKeysUsed": False,
        "limitations": ["Publication was seeded from reviewed Fabric evidence; FHIR/IPFS publication work was not repeated or timed",
            "The authenticated actor and route context are trusted replay inputs, not a new HTTP login experiment",
            "SQLite serializes writers; this does not reproduce Fabric's endorsement/ordering/MVCC pipeline",
            "Functional agreement on one scenario does not establish performance, independent custody or universal equivalence",
            "Database administrator control, deployment hardware/durability and online commit boundaries require separate comparison"]}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-zip", type=Path, required=True);parser.add_argument("--evidence-sha256", required=True)
    parser.add_argument("--native-audit-report", type=Path, required=True);parser.add_argument("--native-report-sha256", required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    args = parser.parse_args()
    files, summary, intents = read_evidence(args.evidence_zip, args.evidence_sha256, args.native_audit_report, args.native_report_sha256)
    output = args.output_root.resolve();output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = replay(files, summary, intents, output)
    report.update(evidenceSHA256=args.evidence_sha256, nativeAuditSHA256=args.native_report_sha256,
        createdAtUTC=datetime.now(timezone.utc).isoformat(), python=platform.python_version(),
        driverSHA256=sha(Path(__file__).read_bytes()), referenceSHA256=sha(Path(sys.modules[SQLReference.__module__].__file__).read_bytes()))
    (output / "SQL_COMPARISON_REPORT.json").write_text(json.dumps(report, indent=2) + "\n")
    print("SQL_FUNCTIONAL_COMPARISON=" + report["result"])
    print("SIGNED_OUTCOMES=" + str(report["signedRequestOutcomesCompared"]) + "/19")
    print("SIGNED_RECEIPT_PROJECTIONS=" + str(report["signedReceiptProjectionsCompared"]) + "/9")
    print("REPORT=" + str(output / "SQL_COMPARISON_REPORT.json"))
    if report["error"]:print("ERROR=" + report["error"])
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as error:
        print("ERROR=" + str(error), file=sys.stderr);sys.exit(1)
