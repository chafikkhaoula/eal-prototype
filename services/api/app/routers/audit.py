from fastapi import APIRouter, Query
from app.clients.fabric import get_patient_timeline
from app.clients.ipfs import gateway_url_for_cid

router = APIRouter()


def redact_receipt(receipt: dict, role: str) -> dict:
    if role == "auditor":
        return receipt

    redacted = dict(receipt)
    redacted["bundleCID"] = "[REDACTED]"
    redacted["fileCID"] = "[REDACTED]"
    redacted["requestOrg"] = "[REDACTED]"
    return redacted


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

    if role != "auditor" and cid:
        cid_value = "[REDACTED]"
        gateway_url = None
    else:
        cid_value = cid
        gateway_url = gateway_url_for_cid(cid) if cid else None

    request_org = receipt.get("requestOrg", "")
    if role != "auditor" and request_org:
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
    }


@router.get("/audit/{patientPseudoId}")
async def audit(patientPseudoId: str, role: str = Query(default="user")):
    receipts = get_patient_timeline(patientPseudoId)
    receipts = sorted(receipts, key=lambda x: x.get("txTimestamp", ""))

    return {
        "patientPseudoId": patientPseudoId,
        "role": role,
        "count": len(receipts),
        "receipts": [redact_receipt(r, role) for r in receipts],
        "timeline": [timeline_item(r, role) for r in receipts],
    }
