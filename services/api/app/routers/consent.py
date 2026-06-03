from fastapi import APIRouter, HTTPException
from app.clients.fabric import create_receipt
from app.models.consent import ConsentRequest
from app.services.consent_store import upsert_consent_policy
from app.services.evidence import normalize_receipt

router = APIRouter()


@router.post("/consent")
async def set_consent(payload: ConsentRequest):
    if not payload.allowedOrgs:
        raise HTTPException(status_code=400, detail="allowedOrgs must not be empty")
    if not payload.resourceTypes:
        raise HTTPException(status_code=400, detail="resourceTypes must not be empty")

    policy = upsert_consent_policy(payload.model_dump())

    receipt = normalize_receipt(
        patient_pseudo_id=policy["patientPseudoId"],
        event_type="CONSENT_UPDATE",
        policy_version=str(policy["version"]),
        validation_passed=True,
        decision="UPDATED",
        resource_type=",".join(policy["resourceTypes"]),
        purpose=policy["purpose"],
        valid_from=policy.get("validFrom", "") or "",
        valid_until=policy.get("validUntil", "") or "",
    )

    fabric_result = create_receipt(receipt)

    return {
        "status": "ok",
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
