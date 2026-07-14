import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path


API_URL = "http://localhost:8000/publish-event"
TOKEN = os.environ["TOKEN"]

CASE_COUNT = 100
RUN_ID = str(time.time_ns())

RESULTS_DIR = Path("results")
RESULTS_DIR.mkdir(exist_ok=True)

RAW_OUTPUT = (
    RESULTS_DIR
    / "valid_publish_campaign_cases.json"
)

SUMMARY_OUTPUT = (
    RESULTS_DIR
    / "valid_publish_campaign_summary.json"
)


def build_payload(
    index: int,
) -> tuple[str, dict]:
    patient_id = (
        f"valid-campaign-{RUN_ID}-{index:03d}"
    )

    # Keep values clinically plausible while
    # varying the bundle content between cases.
    oxygen_saturation = 95 + (index % 5)

    payload = {
        "patientPseudoId": patient_id,
        "patientGender": "female",
        "patientBirthDate": "1999-01-01",
        "organizationId": "ORG_A",
        "purpose": "treatment",
        "observationCode": "59408-5",
        "observationSystem": "http://loinc.org",
        "observationDisplay": (
            "Oxygen saturation in Arterial blood "
            "by Pulse oximetry"
        ),
        "effectiveDateTime": (
            "2026-07-14T12:00:00Z"
        ),
        "valueQuantity": {
            "value": oxygen_saturation,
            "unit": "%",
            "system": (
                "http://unitsofmeasure.org"
            ),
            "code": "%",
        },
        "submitToFhir": False,
    }

    return patient_id, payload


def decode_body(
    body: bytes,
):
    text = body.decode(
        "utf-8",
        errors="replace",
    )

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {
            "raw": text,
        }


def submit_payload(
    payload: dict,
) -> tuple:
    request = urllib.request.Request(
        API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=90.0,
        ) as response:
            body = response.read()

            return (
                response.status,
                decode_body(body),
                None,
            )

    except urllib.error.HTTPError as exc:
        return (
            exc.code,
            decode_body(exc.read()),
            None,
        )

    except Exception as exc:
        return (
            None,
            None,
            {
                "type": type(exc).__name__,
                "detail": str(exc),
                "representation": repr(exc),
            },
        )


def query_timeline(
    patient_id: str,
) -> tuple[list, dict | None]:
    command = [
        "peer",
        "chaincode",
        "query",
        "-C",
        "mychannel",
        "-n",
        "receipts",
        "-c",
        json.dumps(
            {
                "Args": [
                    "GetPatientTimeline",
                    patient_id,
                ]
            },
            separators=(",", ":"),
        ),
    ]

    process = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
    )

    if process.returncode != 0:
        return (
            [],
            {
                "returnCode": process.returncode,
                "stderr": process.stderr.strip(),
                "stdout": process.stdout.strip(),
            },
        )

    stdout = process.stdout.strip()

    if not stdout:
        return (
            [],
            {
                "returnCode": 0,
                "detail": "Empty query response",
            },
        )

    try:
        timeline = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return (
            [],
            {
                "returnCode": 0,
                "detail": str(exc),
                "raw": stdout,
            },
        )

    if not isinstance(timeline, list):
        return (
            [],
            {
                "returnCode": 0,
                "detail": (
                    "Timeline response is not a list"
                ),
                "raw": timeline,
            },
        )

    return timeline, None


def percentile(
    values: list[float],
    percent: float,
) -> float:
    ordered = sorted(values)

    if not ordered:
        return 0.0

    position = (
        percent
        / 100.0
        * (len(ordered) - 1)
    )

    lower = int(position)
    upper = min(
        lower + 1,
        len(ordered) - 1,
    )

    fraction = position - lower

    result = (
        ordered[lower]
        + (
            ordered[upper]
            - ordered[lower]
        )
        * fraction
    )

    return round(result, 3)


def main():
    cases = []

    for index in range(
        1,
        CASE_COUNT + 1,
    ):
        patient_id, payload = build_payload(
            index
        )

        started = time.perf_counter()

        (
            http_status,
            response,
            transport_error,
        ) = submit_payload(payload)

        latency_ms = (
            time.perf_counter() - started
        ) * 1000.0

        timeline, timeline_query_error = (
            query_timeline(patient_id)
        )

        response_receipt = {}

        if isinstance(response, dict):
            response_receipt = (
                response.get("receipt") or {}
            )

        response_cid = (
            response.get("bundleCID", "")
            if isinstance(response, dict)
            else ""
        )

        anchor_receipts = [
            receipt
            for receipt in timeline
            if (
                receipt.get("docType")
                == "IntegrityReceipt"
                and receipt.get("eventType")
                == "CID_ANCHOR"
            )
        ]

        other_receipts = [
            receipt
            for receipt in timeline
            if receipt not in anchor_receipts
        ]

        ledger_cid = ""

        if len(anchor_receipts) == 1:
            ledger_cid = (
                anchor_receipts[0].get(
                    "bundleCID",
                    "",
                )
            )

        operation_outcome = {}

        if isinstance(response, dict):
            operation_outcome = (
                response.get(
                    "operationOutcome"
                )
                or {}
            )

        warnings = [
            issue
            for issue in operation_outcome.get(
                "issue",
                [],
            )
            if issue.get("severity")
            == "warning"
        ]

        blocking_validation_issues = [
            issue
            for issue in operation_outcome.get(
                "issue",
                [],
            )
            if issue.get("severity")
            in {
                "error",
                "fatal",
            }
        ]

        accepted = (
            http_status is not None
            and 200 <= http_status < 300
            and isinstance(response, dict)
            and response.get("status") == "ok"
            and response.get(
                "validationPassed"
            ) is True
            and bool(response_cid)
            and response_receipt.get(
                "receiptType"
            ) == "IntegrityReceipt"
            and response_receipt.get(
                "eventType"
            ) == "CID_ANCHOR"
            and response_receipt.get(
                "validationPassed"
            ) is True
            and len(
                blocking_validation_issues
            ) == 0
        )

        exactly_one_anchor = (
            len(anchor_receipts) == 1
        )

        cid_match = (
            bool(response_cid)
            and bool(ledger_cid)
            and response_cid == ledger_cid
        )

        ledger_receipt_valid = (
            exactly_one_anchor
            and anchor_receipts[0].get(
                "validationPassed"
            ) is True
            and anchor_receipts[0].get(
                "patientPseudoId"
            ) == patient_id
            and not other_receipts
        )

        case_passed = (
            accepted
            and exactly_one_anchor
            and ledger_receipt_valid
            and cid_match
            and transport_error is None
            and timeline_query_error is None
        )

        case = {
            "caseNumber": index,
            "patientPseudoId": patient_id,
            "httpStatus": http_status,
            "accepted": accepted,
            "validationPassed": (
                response.get(
                    "validationPassed"
                )
                if isinstance(
                    response,
                    dict,
                )
                else None
            ),
            "responseCID": response_cid,
            "ledgerCID": ledger_cid,
            "cidMatch": cid_match,
            "timelineReceiptCount": len(
                timeline
            ),
            "anchorReceiptCount": len(
                anchor_receipts
            ),
            "unexpectedReceiptCount": len(
                other_receipts
            ),
            "exactlyOneAnchor": (
                exactly_one_anchor
            ),
            "ledgerReceiptValid": (
                ledger_receipt_valid
            ),
            "profileVersion": (
                anchor_receipts[0].get(
                    "profileVersion"
                )
                if len(anchor_receipts) == 1
                else None
            ),
            "warningCount": len(warnings),
            "blockingValidationIssueCount": (
                len(blocking_validation_issues)
            ),
            "latencyMs": round(
                latency_ms,
                3,
            ),
            "transportError": transport_error,
            "timelineQueryError": (
                timeline_query_error
            ),
            "casePassed": case_passed,
            "response": response,
            "timeline": timeline,
        }

        cases.append(case)

        print(
            f"{index:03d}/{CASE_COUNT} "
            f"HTTP={http_status} "
            f"accepted={accepted} "
            f"anchors={len(anchor_receipts)} "
            f"cidMatch={cid_match} "
            f"passed={case_passed}"
        )

    RAW_OUTPUT.write_text(
        json.dumps(
            cases,
            indent=2,
        )
        + "\n"
    )

    accepted_count = sum(
        1
        for case in cases
        if case["accepted"]
    )

    exactly_one_anchor_count = sum(
        1
        for case in cases
        if case["exactlyOneAnchor"]
    )

    passed_count = sum(
        1
        for case in cases
        if case["casePassed"]
    )

    missing_anchor_count = sum(
        1
        for case in cases
        if case["anchorReceiptCount"] == 0
    )

    duplicate_anchor_count = sum(
        1
        for case in cases
        if case["anchorReceiptCount"] > 1
    )

    cid_mismatch_count = sum(
        1
        for case in cases
        if not case["cidMatch"]
    )

    unexpected_receipt_count = sum(
        case["unexpectedReceiptCount"]
        for case in cases
    )

    transport_error_count = sum(
        1
        for case in cases
        if case["transportError"]
        is not None
    )

    timeline_query_error_count = sum(
        1
        for case in cases
        if case["timelineQueryError"]
        is not None
    )

    blocking_issue_count = sum(
        case[
            "blockingValidationIssueCount"
        ]
        for case in cases
    )

    warning_count = sum(
        case["warningCount"]
        for case in cases
    )

    latencies = [
        float(case["latencyMs"])
        for case in cases
    ]

    profile_version_counts = dict(
        Counter(
            str(case["profileVersion"])
            for case in cases
        )
    )

    http_status_counts = dict(
        Counter(
            str(case["httpStatus"])
            for case in cases
        )
    )

    summary = {
        "experiment": (
            "valid_publish_positive_control"
        ),
        "campaignVersion": "1.0",
        "runId": RUN_ID,
        "totalCases": len(cases),
        "acceptedCount": accepted_count,
        "acceptanceRatePercent": round(
            100.0
            * accepted_count
            / len(cases),
            3,
        ),
        "passedCount": passed_count,
        "passRatePercent": round(
            100.0
            * passed_count
            / len(cases),
            3,
        ),
        "exactlyOneAnchorCount": (
            exactly_one_anchor_count
        ),
        "missingAnchorCount": (
            missing_anchor_count
        ),
        "duplicateAnchorCount": (
            duplicate_anchor_count
        ),
        "cidMismatchCount": (
            cid_mismatch_count
        ),
        "unexpectedReceiptCount": (
            unexpected_receipt_count
        ),
        "transportErrorCount": (
            transport_error_count
        ),
        "timelineQueryErrorCount": (
            timeline_query_error_count
        ),
        "blockingValidationIssueCount": (
            blocking_issue_count
        ),
        "validationWarningCount": (
            warning_count
        ),
        "httpStatusCounts": (
            http_status_counts
        ),
        "profileVersionCounts": (
            profile_version_counts
        ),
        "latencyMs": {
            "mean": round(
                sum(latencies)
                / len(latencies),
                3,
            ),
            "min": round(
                min(latencies),
                3,
            ),
            "p50": percentile(
                latencies,
                50,
            ),
            "p95": percentile(
                latencies,
                95,
            ),
            "max": round(
                max(latencies),
                3,
            ),
        },
        "positiveControlInvariantVerified": (
            accepted_count == len(cases)
            and passed_count == len(cases)
            and exactly_one_anchor_count
            == len(cases)
            and missing_anchor_count == 0
            and duplicate_anchor_count == 0
            and cid_mismatch_count == 0
            and unexpected_receipt_count == 0
            and transport_error_count == 0
            and timeline_query_error_count == 0
            and blocking_issue_count == 0
        ),
        "rawCasesFile": str(RAW_OUTPUT),
    }

    SUMMARY_OUTPUT.write_text(
        json.dumps(
            summary,
            indent=2,
        )
        + "\n"
    )

    print()
    print(SUMMARY_OUTPUT)
    print(
        json.dumps(
            summary,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
