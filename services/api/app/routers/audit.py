from fastapi import APIRouter, Request
from app.clients.fabric import get_patient_timeline
from app.clients.ipfs import gateway_url_for_cid

router = APIRouter()

FULL_VIEW_ROLES = {"Auditor", "Admin", "auditor", "admin"}


def can_view_full(role: str) -> bool:
    return role in FULL_VIEW_ROLES


def redact_receipt(receipt: dict, role: str) -> dict:
    if can_view_full(role):
        return receipt

    redacted = dict(receipt)
    if redacted.get("bundleCID"):
        redacted["bundleCID"] = "[REDACTED]"
    if redacted.get("fileCID"):
        redacted["fileCID"] = "[REDACTED]"
    if redacted.get("requestOrg"):
        redacted["requestOrg"] = "[REDACTED]"
    return redacted


def build_details(receipt: dict, role: str) -> dict:
    event_type = receipt.get("eventType", "")
    full = can_view_full(role)

    details = {
        "patientPseudoId": receipt.get("patientPseudoId"),
        "eventType": event_type,
        "decision": receipt.get("decision", ""),
        "resourceType": receipt.get("resourceType", ""),
        "purpose": receipt.get("purpose", ""),
        "policyVersion": receipt.get("policyVersion", ""),
        "profileVersion": receipt.get("profileVersion", ""),
        "validationPassed": receipt.get("validationPassed", False),
        "txTimestamp": receipt.get("txTimestamp", ""),
    }

    if event_type == "CONSENT_UPDATE":
        details["consentData"] = {
            "resourceTypes": receipt.get("resourceType", ""),
            "purpose": receipt.get("purpose", ""),
            "policyVersion": receipt.get("policyVersion", ""),
        }

    elif event_type in {"ACCESS_GRANTED", "ACCESS_DENIED"}:
        details["accessData"] = {
            "decision": receipt.get("decision", ""),
            "requestOrg": receipt.get("requestOrg", "") if full else "[REDACTED]",
            "resourceType": receipt.get("resourceType", ""),
            "purpose": receipt.get("purpose", ""),
            "policyVersion": receipt.get("policyVersion", ""),
        }

    elif event_type == "CID_ANCHOR":
        bundle_cid = receipt.get("bundleCID", "")
        details["publishData"] = {
            "bundleCID": bundle_cid if full else "[REDACTED]",
            "resourceType": receipt.get("resourceType", ""),
            "purpose": receipt.get("purpose", ""),
            "gatewayUrl": gateway_url_for_cid(bundle_cid) if full and bundle_cid else None,
        }

    elif event_type == "FILE_CID_ANCHOR":
        file_cid = receipt.get("fileCID", "")
        details["publishData"] = {
            "fileCID": file_cid if full else "[REDACTED]",
            "resourceType": receipt.get("resourceType", ""),
            "purpose": receipt.get("purpose", ""),
            "gatewayUrl": gateway_url_for_cid(file_cid) if full and file_cid else None,
        }

    return details


def timeline_item(receipt: dict, role: str) -> dict:
    event_type = receipt.get("eventType", "")
    cid = ""
    cid_type = None
    kind = "other"
    summary = event_type

    if event_type == "CONSENT_UPDATE":
        kind = "consent"
        summary = "Consent policy updated"
    elif event_type in {"ACCESS_GRANTED", "ACCESS_DENIED"}:
        kind = "access"
        summary = f"Access {receipt.get('decision', '').lower()}"
    elif event_type == "CID_ANCHOR":
        kind = "publish"
        cid_type = "bundle"
        cid = receipt.get("bundleCID", "")
        summary = "Bundle CID anchored"
    elif event_type == "FILE_CID_ANCHOR":
        kind = "publish"
        cid_type = "file"
        cid = receipt.get("fileCID", "")
        summary = "File CID anchored"

    full = can_view_full(role)

    if not full and cid:
        cid_value = "[REDACTED]"
        gateway_url = None
    else:
        cid_value = cid
        gateway_url = gateway_url_for_cid(cid) if cid else None

    request_org = receipt.get("requestOrg", "")
    if not full and request_org:
        request_org = "[REDACTED]"

    return {
        "id": receipt.get("id"),
        "timestamp": receipt.get("txTimestamp"),
        "kind": kind,
        "eventType": event_type,
        "summary": summary,
        "decision": receipt.get("decision", ""),
        "resourceType": receipt.get("resourceType", ""),
        "purpose": receipt.get("purpose", ""),
        "requestOrg": request_org,
        "cidType": cid_type,
        "cid": cid_value,
        "gatewayUrl": gateway_url,
        "policyVersion": receipt.get("policyVersion", ""),
        "profileVersion": receipt.get("profileVersion", ""),
        "validationPassed": receipt.get("validationPassed", False),
        "details": build_details(receipt, role),
        "rawReceipt": redact_receipt(receipt, role),
    }


@router.get("/audit/{patientPseudoId}")
async def audit(patientPseudoId: str, request: Request):
    payload = getattr(request.state, "user", {}) or {}
    role = payload.get("role", "user")
    receipts = get_patient_timeline(patientPseudoId)
    receipts = sorted(receipts, key=lambda x: x.get("txTimestamp", ""))

    return {
        "patientPseudoId": patientPseudoId,
        "role": role,
        "count": len(receipts),
        "receipts": [redact_receipt(r, role) for r in receipts],
        "timeline": [timeline_item(r, role) for r in receipts],
    }
