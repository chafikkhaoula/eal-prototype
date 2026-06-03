from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.services import consent_store
from app.services.access_policy import evaluate_access
from app.services.evidence import normalize_receipt
from app.clients.fabric import create_receipt

router = APIRouter()


class AccessRequest(BaseModel):
    patientPseudoId: str
    requestOrg: str
    resourceType: str
    purpose: str


def _duration_days(valid_from: Any, valid_until: Any):
    if not valid_from or not valid_until:
        return None

    def parse_dt(value: Any):
        if isinstance(value, datetime):
            dt = value
        else:
            text = str(value).strip()
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            dt = datetime.fromisoformat(text)

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)

        return dt

    start = parse_dt(valid_from)
    end = parse_dt(valid_until)
    return (end - start).days


def _load_policy(patient_pseudo_id: str):
    return consent_store.get_consent_policy(patient_pseudo_id)


@router.post("/access-request")
async def access_request(payload: AccessRequest):
    try:
        policy = _load_policy(payload.patientPseudoId)
    except Exception as exc:
        raise HTTPException(status_code=500, detail={"raw": str(exc)})

    if not policy:
        raise HTTPException(
            status_code=404,
            detail={"raw": f"No consent policy found for patient {payload.patientPseudoId}"},
        )

    decision, event_type, reason = evaluate_access(
        policy=policy,
        request_org=payload.requestOrg,
        resource_type=payload.resourceType,
        purpose=payload.purpose,
    )

    policy_version = policy.get("version", policy.get("policyVersion", ""))
    valid_from = policy.get("validFrom")
    valid_until = policy.get("validUntil")

    receipt = normalize_receipt(
        patient_pseudo_id=payload.patientPseudoId,
        event_type=event_type,
        policy_version=str(policy_version),
        validation_passed=True,
        decision=decision,
        request_org=payload.requestOrg,
        resource_type=payload.resourceType,
        purpose=payload.purpose,
        valid_from=valid_from or "",
        valid_until=valid_until or "",
    )
    create_receipt(receipt)

    return {
        "patientPseudoId": payload.patientPseudoId,
        "decision": decision,
        "reason": reason,
        "requestOrg": payload.requestOrg,
        "resourceType": payload.resourceType,
        "purpose": payload.purpose,
        "policyVersion": policy_version,
        "validFrom": valid_from,
        "validUntil": valid_until,
        "durationDays": _duration_days(valid_from, valid_until),
        "receipt": receipt,
    }
