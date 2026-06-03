import uuid
from datetime import datetime, timezone
from app.core.config import settings


def now_utc_z() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def normalize_receipt(
    *,
    patient_pseudo_id: str,
    event_type: str,
    policy_version: str,
    validation_passed: bool,
    bundle_cid: str = "",
    file_cid: str = "",
    decision: str = "",
    request_org: str = "",
    resource_type: str = "",
    purpose: str = "",
    valid_from: str = "",
    valid_until: str = "",
) -> dict:
    if event_type in {"CID_ANCHOR", "FILE_CID_ANCHOR"} and not validation_passed:
        raise ValueError("Invariant 1 violated: no anchor receipt without validation pass")

    if event_type == "CID_ANCHOR" and not bundle_cid:
        raise ValueError("bundleCID is required for CID_ANCHOR")

    if event_type == "FILE_CID_ANCHOR" and not file_cid:
        raise ValueError("fileCID is required for FILE_CID_ANCHOR")

    if event_type in {"ACCESS_GRANTED", "ACCESS_DENIED"} and not decision:
        raise ValueError("Invariant 2 preparation: access decisions must include a decision field")

    return {
        "id": str(uuid.uuid4()),
        "patientPseudoId": patient_pseudo_id,
        "eventType": event_type,
        "bundleCID": bundle_cid,
        "fileCID": file_cid,
        "decision": decision,
        "requestOrg": request_org,
        "resourceType": resource_type,
        "purpose": purpose,
        "policyVersion": policy_version,
        "profileVersion": settings.PROFILE_VERSION,
        "validationPassed": validation_passed,
        "txTimestamp": now_utc_z(),
        "validFrom": valid_from or None,
        "validUntil": valid_until or None,
    }
