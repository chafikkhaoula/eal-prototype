from collections import defaultdict
from fastapi import APIRouter, Request, HTTPException
from starlette.concurrency import run_in_threadpool
from app.clients.fabric import get_patient_timeline
from app.clients.ipfs import gateway_url_for_cid

router = APIRouter()

FULL_VIEW_ROLES = {"Auditor", "Admin", "auditor", "admin"}


def can_view_full(role: str) -> bool:
    return role in FULL_VIEW_ROLES


def source_workflow_for_event(event_type: str) -> str:
    if event_type in {"PUBLISH", "CID_ANCHOR", "FILE_CID_ANCHOR"}:
        return "publish"
    if event_type in {
        "CONSENT_CREATE",
        "CONSENT_UPDATE",
        "CONSENT_REVOKE",
    }:
        return "consent"
    if event_type in {"ACCESS_GRANTED", "ACCESS_DENIED"}:
        return "access"
    return "other"


def event_status(receipt: dict) -> str:
    event_type = receipt.get("eventType", "")
    if event_type == "ACCESS_GRANTED":
        return "granted"
    if event_type == "ACCESS_DENIED":
        return "denied"
    if receipt.get("validationPassed") is True:
        return "validated"
    return "recorded"


def redact_value(value: str, full: bool) -> str:
    if not value:
        return ""
    return value if full else "[REDACTED]"


def build_correlation_id(receipt: dict) -> str:
    patient = receipt.get("patientPseudoId", "")
    policy = str(receipt.get("policyVersion", ""))
    purpose = receipt.get("purpose", "")
    resource = receipt.get("resourceType", "")
    event_type = receipt.get("eventType", "")
    ts = receipt.get("txTimestamp", "")
    day = ts[:10] if ts else "unknown-date"
    return f"{patient}|{policy}|{purpose}|{resource}|{day}|{source_workflow_for_event(event_type)}"


def build_traceability(receipt: dict, role: str) -> dict:
    full = can_view_full(role)
    event_type = receipt.get("eventType", "")
    actor_org = receipt.get("actorOrg") or receipt.get("organizationId") or receipt.get("requestOrg", "")
    bundle_cid = receipt.get("bundleCID", "")
    file_cid = receipt.get("fileCID", "")
    effective_cid = bundle_cid or file_cid
    gateway_url = gateway_url_for_cid(effective_cid) if full and effective_cid else None

    return {
        "receiptId": receipt.get("id", ""),
        "correlationId": build_correlation_id(receipt),
        "sourceWorkflow": source_workflow_for_event(event_type),
        "evidenceType": event_type,
        "actorOrg": redact_value(actor_org, full),
        "policyVersion": receipt.get("policyVersion", ""),
        "txTimestamp": receipt.get("txTimestamp", ""),
        "bundleCID": redact_value(bundle_cid, full),
        "fileCID": redact_value(file_cid, full),
        "cidPresent": bool(effective_cid),
        "gatewayAvailable": bool(gateway_url),
        "gatewayUrl": gateway_url,
        "validationPassed": receipt.get("validationPassed", False),
        "decision": receipt.get("decision", ""),
        "purpose": receipt.get("purpose", ""),
        "resourceType": receipt.get("resourceType", ""),
        "status": event_status(receipt),
    }


def build_details(receipt: dict, role: str) -> dict:
    full = can_view_full(role)
    return {
        "patientPseudoId": receipt.get("patientPseudoId"),
        "eventType": receipt.get("eventType", ""),
        "decision": receipt.get("decision", ""),
        "resourceType": receipt.get("resourceType", ""),
        "purpose": receipt.get("purpose", ""),
        "policyVersion": receipt.get("policyVersion", ""),
        "profileVersion": receipt.get("profileVersion", ""),
        "validationPassed": receipt.get("validationPassed", False),
        "txTimestamp": receipt.get("txTimestamp", ""),
        "validFrom": receipt.get("validFrom"),
        "validUntil": receipt.get("validUntil"),
        "requestOrg": redact_value(receipt.get("requestOrg", ""), full),
        "organizationId": redact_value(receipt.get("organizationId", ""), full),
        "bundleCID": redact_value(receipt.get("bundleCID", ""), full),
        "fileCID": redact_value(receipt.get("fileCID", ""), full),
    }


def redact_receipt(receipt: dict, role: str) -> dict:
    full = can_view_full(role)
    redacted = dict(receipt)
    if not full:
        for key in ("bundleCID", "fileCID", "requestOrg", "organizationId"):
            if redacted.get(key):
                redacted[key] = "[REDACTED]"
    return redacted


def timeline_item(receipt: dict, role: str, order_index: int) -> dict:
    event_type = receipt.get("eventType", "")
    kind = source_workflow_for_event(event_type)
    full = can_view_full(role)

    cid = receipt.get("bundleCID", "") or receipt.get("fileCID", "")
    gateway_url = gateway_url_for_cid(cid) if full and cid else None
    actor_org = receipt.get("actorOrg") or receipt.get("organizationId") or receipt.get("requestOrg", "")

    summary = event_type
    if event_type == "PUBLISH":
        summary = "Clinical content published and CID recorded"
    elif event_type == "CONSENT_CREATE":
        summary = "Consent policy created"
    elif event_type == "CONSENT_UPDATE":
        summary = "Consent policy updated"
    elif event_type == "CONSENT_REVOKE":
        summary = "Consent policy revoked"
    elif event_type == "ACCESS_GRANTED":
        summary = "Access granted"
    elif event_type == "ACCESS_DENIED":
        summary = "Access denied"
    elif event_type == "CID_ANCHOR":
        summary = "Bundle CID anchored"
    elif event_type == "FILE_CID_ANCHOR":
        summary = "File CID anchored"

    return {
        "id": receipt.get("id", f"event-{order_index}"),
        "orderIndex": order_index,
        "timestamp": receipt.get("txTimestamp", ""),
        "kind": kind,
        "eventType": event_type,
        "summary": summary,
        "decision": receipt.get("decision", ""),
        "resourceType": receipt.get("resourceType", ""),
        "purpose": receipt.get("purpose", ""),
        "actorOrg": redact_value(actor_org, full),
        "cid": redact_value(cid, full),
        "gatewayUrl": gateway_url,
        "policyVersion": receipt.get("policyVersion", ""),
        "profileVersion": receipt.get("profileVersion", ""),
        "validationPassed": receipt.get("validationPassed", False),
        "sourceWorkflow": source_workflow_for_event(event_type),
        "status": event_status(receipt),
        "validFrom": receipt.get("validFrom"),
        "validUntil": receipt.get("validUntil"),
        "traceability": build_traceability(receipt, role),
        "details": build_details(receipt, role),
        "rawReceipt": redact_receipt(receipt, role),
    }


def enrich_links(timeline: list[dict]) -> list[dict]:
    by_correlation = defaultdict(list)
    by_policy = defaultdict(list)
    by_cid = defaultdict(list)
    by_hash = defaultdict(list)
    by_id = {item["id"]: item for item in timeline}

    for item in timeline:
        if item["rawReceipt"].get("policyHash"):
            by_hash[item["rawReceipt"]["policyHash"]].append(item["id"])
        corr = item["traceability"]["correlationId"]
        by_correlation[corr].append(item["id"])

        policy = item.get("policyVersion", "")
        if policy:
            by_policy[policy].append(item["id"])

        cid = item["traceability"].get("bundleCID") or item["traceability"].get("fileCID") or item.get("cid")
        if cid and cid != "[REDACTED]":
            by_cid[cid].append(item["id"])

    for item in timeline:
        corr = item["traceability"]["correlationId"]
        policy = item.get("policyVersion", "")
        cid = item["traceability"].get("bundleCID") or item["traceability"].get("fileCID") or item.get("cid")

        item["links"] = {
            "publicationEventId": item["rawReceipt"].get("publishReceiptId") if item["rawReceipt"].get("publishReceiptId") in by_id else None,
            "samePolicyHashEventIds": [v for v in by_hash.get(item["rawReceipt"].get("policyHash"), []) if v != item["id"]],
            "correlationId": corr,
            "relatedEventIds": [x for x in by_correlation[corr] if x != item["id"]],
            "samePolicyEventIds": [x for x in by_policy.get(policy, []) if x != item["id"]],
            "sameCidEventIds": [x for x in by_cid.get(cid, []) if x != item["id"]] if cid else [],
        }

    return timeline


def build_chain_summary(timeline: list[dict]) -> dict:
    counts_by_workflow = defaultdict(int)
    counts_by_status = defaultdict(int)
    counts_by_event_type = defaultdict(int)

    for item in timeline:
        counts_by_workflow[item["sourceWorkflow"]] += 1
        counts_by_status[item["status"]] += 1
        counts_by_event_type[item["eventType"]] += 1

    return {
        "eventCount": len(timeline),
        "workflowCounts": dict(counts_by_workflow),
        "statusCounts": dict(counts_by_status),
        "eventTypeCounts": dict(counts_by_event_type),
        "correlationCount": len(set(item["traceability"]["correlationId"] for item in timeline)),
    }


@router.get("/audit/{patientPseudoId}")
async def audit(patientPseudoId: str, request: Request):
    payload = getattr(request.state, "user", {}) or {}
    role = payload.get("role", "user")
    if patientPseudoId not in payload.get("patients", []):
        raise HTTPException(status_code=403, detail="Patient outside enrolled scope")

    receipts = await run_in_threadpool(
        get_patient_timeline,
        patientPseudoId,
    )
    receipts = sorted(receipts, key=lambda x: x.get("txTimestamp", ""))

    timeline = [timeline_item(r, role, idx + 1) for idx, r in enumerate(receipts)]
    timeline = enrich_links(timeline)

    return {
        "patientPseudoId": patientPseudoId,
        "role": role,
        "count": len(receipts),
        "chainSummary": build_chain_summary(timeline),
        "timeline": timeline,
        "receipts": [redact_receipt(r, role) for r in receipts],
    }
