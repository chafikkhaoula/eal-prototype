import copy
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path


API_URL = "http://localhost:8000/publish-event"
TOKEN = os.environ["TOKEN"]

CASES_PER_CLASS = 20

RESULTS_DIR = Path("results")
RESULTS_DIR.mkdir(exist_ok=True)

RAW_OUTPUT = (
    RESULTS_DIR
    / "invalid_publish_campaign_cases.json"
)

SUMMARY_OUTPUT = (
    RESULTS_DIR
    / "invalid_publish_campaign_summary.json"
)


BASE_PAYLOAD = {
    "patientPseudoId": "",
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
    "effectiveDateTime": "2026-07-14T12:00:00Z",
    "valueQuantity": {
        "value": 98,
        "unit": "%",
        "system": "http://unitsofmeasure.org",
        "code": "%",
    },
    "submitToFhir": False,
}


def build_case(
    error_class: str,
    index: int,
) -> tuple[str, dict]:
    patient_id = (
        f"invalid-campaign-"
        f"{error_class}-"
        f"{index:03d}-"
        f"{time.time_ns()}"
    )

    payload = copy.deepcopy(BASE_PAYLOAD)
    payload["patientPseudoId"] = patient_id

    if error_class == "missing_required_field":
        payload.pop("organizationId")

    elif error_class == "invalid_value_range":
        payload["valueQuantity"]["value"] = (
            150 + index
        )

    elif error_class == "invalid_unit":
        payload["valueQuantity"]["unit"] = "mg"
        payload["valueQuantity"]["code"] = "mg"

    elif error_class == "invalid_gender":
        payload["patientGender"] = (
            "invalid-gender"
        )

    elif error_class == "invalid_fhir_datetime":
        payload["effectiveDateTime"] = (
            f"invalid-fhir-date-{index}"
        )

    else:
        raise ValueError(
            f"Unsupported error class: {error_class}"
        )

    return patient_id, payload


def query_timeline(
    patient_id: str,
) -> list:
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
        return []

    stdout = process.stdout.strip()

    if not stdout:
        return []

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return []

    if not isinstance(data, list):
        return []

    return data


def classify_receipts(
    timeline: list,
) -> dict:
    cid_anchors = [
        receipt
        for receipt in timeline
        if receipt.get("eventType")
        in {
            "CID_ANCHOR",
            "FILE_CID_ANCHOR",
        }
    ]

    integrity_receipts = [
        receipt
        for receipt in timeline
        if receipt.get("docType")
        == "IntegrityReceipt"
    ]

    return {
        "receiptCount": len(timeline),
        "cidAnchorCount": len(cid_anchors),
        "integrityReceiptCount": len(
            integrity_receipts
        ),
        "falseAnchorCount": len(cid_anchors),
    }


def decode_response_body(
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
    headers: dict,
) -> tuple:
    request = urllib.request.Request(
        API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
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
                decode_response_body(body),
                None,
            )

    except urllib.error.HTTPError as exc:
        body = exc.read()

        return (
            exc.code,
            decode_response_body(body),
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


def main():
    error_classes = [
        "missing_required_field",
        "invalid_value_range",
        "invalid_unit",
        "invalid_gender",
        "invalid_fhir_datetime",
    ]

    cases = []

    headers = {
        "Authorization": f"Bearer {TOKEN}",
        "Content-Type": "application/json",
    }

    for error_class in error_classes:
        for index in range(
            1,
            CASES_PER_CLASS + 1,
        ):
            patient_id, payload = build_case(
                error_class,
                index,
            )

            started = time.perf_counter()

            (
                status_code,
                detail,
                transport_error,
            ) = submit_payload(
                payload,
                headers,
            )

            latency_ms = (
                time.perf_counter() - started
            ) * 1000.0

            timeline = query_timeline(
                patient_id
            )

            evidence = classify_receipts(
                timeline
            )

            rejected = (
                status_code is not None
                and status_code >= 400
            )

            case = {
                "caseNumber": len(cases) + 1,
                "errorClass": error_class,
                "patientPseudoId": patient_id,
                "httpStatus": status_code,
                "rejected": rejected,
                "latencyMs": round(
                    latency_ms,
                    3,
                ),
                "transportError": transport_error,
                "response": detail,
                **evidence,
            }

            cases.append(case)

            print(
                f"{case['caseNumber']:03d}/100 "
                f"{error_class:<24} "
                f"HTTP={status_code} "
                f"rejected={rejected} "
                f"anchors="
                f"{evidence['cidAnchorCount']}"
            )

    RAW_OUTPUT.write_text(
        json.dumps(
            cases,
            indent=2,
        )
        + "\n"
    )

    class_groups = defaultdict(list)

    for case in cases:
        class_groups[
            case["errorClass"]
        ].append(case)

    class_results = []

    for error_class in error_classes:
        group = class_groups[error_class]

        rejected_count = sum(
            1
            for case in group
            if case["rejected"]
        )

        class_results.append(
            {
                "errorClass": error_class,
                "caseCount": len(group),
                "rejectedCount": rejected_count,
                "rejectionRatePercent": round(
                    100.0
                    * rejected_count
                    / len(group),
                    3,
                ),
                "receiptCount": sum(
                    case["receiptCount"]
                    for case in group
                ),
                "cidAnchorCount": sum(
                    case["cidAnchorCount"]
                    for case in group
                ),
                "integrityReceiptCount": sum(
                    case[
                        "integrityReceiptCount"
                    ]
                    for case in group
                ),
                "falseAnchorCount": sum(
                    case["falseAnchorCount"]
                    for case in group
                ),
                "httpStatusCounts": dict(
                    Counter(
                        str(case["httpStatus"])
                        for case in group
                    )
                ),
                "transportErrorCount": sum(
                    1
                    for case in group
                    if case["transportError"]
                    is not None
                ),
            }
        )

    total_cases = len(cases)

    rejected_count = sum(
        1
        for case in cases
        if case["rejected"]
    )

    false_anchor_count = sum(
        case["falseAnchorCount"]
        for case in cases
    )

    summary = {
        "experiment": (
            "validation_before_anchoring_campaign"
        ),
        "campaignVersion": "1.0",
        "totalCases": total_cases,
        "casesPerClass": CASES_PER_CLASS,
        "errorClassCount": len(error_classes),
        "rejectedCount": rejected_count,
        "rejectionRatePercent": round(
            100.0
            * rejected_count
            / total_cases,
            3,
        ),
        "totalReceiptCount": sum(
            case["receiptCount"]
            for case in cases
        ),
        "cidAnchorCount": sum(
            case["cidAnchorCount"]
            for case in cases
        ),
        "integrityReceiptCount": sum(
            case["integrityReceiptCount"]
            for case in cases
        ),
        "falseAnchorCount": false_anchor_count,
        "zeroFalseAnchorInvariantVerified": (
            rejected_count == total_cases
            and false_anchor_count == 0
        ),
        "transportErrorCount": sum(
            1
            for case in cases
            if case["transportError"]
            is not None
        ),
        "classResults": class_results,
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
