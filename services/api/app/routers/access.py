import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel

from app.clients.fabric import (
    evaluate_access_and_create_receipt,
)
from app.core.config import settings

router = APIRouter()


class AccessRequest(BaseModel):
    patientPseudoId: str
    requestOrg: str
    resourceType: str
    purpose: str


def _duration_days(
    valid_from: Any,
    valid_until: Any,
):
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


@router.post("/access-request")
async def access_request(
    payload: AccessRequest,
):
    receipt_id = str(uuid.uuid4())

    try:
        receipt = await run_in_threadpool(
            evaluate_access_and_create_receipt,
            receipt_id=receipt_id,
            patient_pseudo_id=payload.patientPseudoId,
            request_org=payload.requestOrg,
            resource_type=payload.resourceType,
            purpose=payload.purpose,
            profile_version=settings.PROFILE_VERSION,
        )
    except RuntimeError as exc:
        message = str(exc)
        lowered = message.lower()

        if (
            "consent policy" in lowered
            and "does not exist" in lowered
        ):
            raise HTTPException(
                status_code=404,
                detail={
                    "raw": (
                        "No consent policy found for patient "
                        f"{payload.patientPseudoId}"
                    )
                },
            ) from exc

        raise HTTPException(
            status_code=500,
            detail={"raw": message},
        ) from exc

    decision = receipt.get("decision", "")
    reason = receipt.get("reason", "")
    policy_version = receipt.get(
        "policyVersion",
        "",
    )
    valid_from = receipt.get("validFrom")
    valid_until = receipt.get("validUntil")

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
        "durationDays": _duration_days(
            valid_from,
            valid_until,
        ),
        "consentEvaluation": "atomic-ledger-transaction",
        "receipt": receipt,
    }
