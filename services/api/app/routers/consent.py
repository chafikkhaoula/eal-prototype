from fastapi import APIRouter, HTTPException
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel

from app.clients.fabric import create_receipt
from app.models.consent import ConsentRequest
from app.services.consent_store import (
    revoke_consent,
    upsert_consent_policy,
)
from app.services.evidence import normalize_receipt

router = APIRouter()


class ConsentRevokeRequest(BaseModel):
    patientPseudoId: str


@router.post("/consent")
async def set_consent(payload: ConsentRequest):
    if not payload.allowedOrgs:
        raise HTTPException(
            status_code=400,
            detail="allowedOrgs must not be empty",
        )

    if not payload.resourceTypes:
        raise HTTPException(
            status_code=400,
            detail="resourceTypes must not be empty",
        )

    try:
        policy = await run_in_threadpool(
            upsert_consent_policy,
            payload.model_dump(),
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail={"raw": str(exc)},
        ) from exc

    is_creation = policy["version"] == 1

    receipt = normalize_receipt(
        patient_pseudo_id=policy["patientPseudoId"],
        event_type=(
            "CONSENT_CREATE"
            if is_creation
            else "CONSENT_UPDATE"
        ),
        policy_version=str(policy["version"]),
        validation_passed=True,
        decision=(
            "CREATED"
            if is_creation
            else "UPDATED"
        ),
        resource_type=",".join(policy["resourceTypes"]),
        purpose=policy["purpose"],
        valid_from=policy.get("validFrom", "") or "",
        valid_until=policy.get("validUntil", "") or "",
    )

    fabric_result = await run_in_threadpool(
        create_receipt,
        receipt,
    )

    return {
        "status": "ok",
        "consentState": "ledger",
        "policy": policy,
        "receipt": receipt,
        "fabricResult": fabric_result,
        "patientPseudoId": policy.get("patientPseudoId"),
        "version": policy.get("version"),
        "updatedAt": policy.get("updatedAt"),
        "purpose": policy.get("purpose"),
        "enabled": policy.get("enabled"),
        "allowedOrgs": policy.get("allowedOrgs"),
        "resourceTypes": policy.get("resourceTypes"),
        "validFrom": policy.get("validFrom"),
        "validUntil": policy.get("validUntil"),
    }


@router.post("/consent/revoke")
async def revoke_patient_consent(
    payload: ConsentRevokeRequest,
):
    try:
        policy = await run_in_threadpool(
            revoke_consent,
            payload.patientPseudoId,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail={"raw": str(exc)},
        ) from exc

    receipt = normalize_receipt(
        patient_pseudo_id=policy["patientPseudoId"],
        event_type="CONSENT_REVOKE",
        policy_version=str(policy["version"]),
        validation_passed=True,
        decision="REVOKED",
        resource_type=",".join(policy["resourceTypes"]),
        purpose=policy["purpose"],
        valid_from=policy.get("validFrom", "") or "",
        valid_until=policy.get("validUntil", "") or "",
    )

    fabric_result = await run_in_threadpool(
        create_receipt,
        receipt,
    )

    return {
        "status": "ok",
        "consentState": "ledger",
        "policy": policy,
        "receipt": receipt,
        "fabricResult": fabric_result,
        "patientPseudoId": policy.get("patientPseudoId"),
        "version": policy.get("version"),
        "updatedAt": policy.get("updatedAt"),
        "purpose": policy.get("purpose"),
        "enabled": policy.get("enabled"),
        "allowedOrgs": policy.get("allowedOrgs"),
        "resourceTypes": policy.get("resourceTypes"),
        "validFrom": policy.get("validFrom"),
        "validUntil": policy.get("validUntil"),
    }
