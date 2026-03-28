from fastapi import APIRouter
from app.clients.fabric import create_receipt
from app.models.access import AccessRequest
from app.services.access_policy import evaluate_access
from app.services.consent_store import get_consent_policy
from app.services.evidence import normalize_receipt

router = APIRouter()


@router.post("/access-request")
async def access_request(payload: AccessRequest):
    policy = get_consent_policy(payload.patientPseudoId)

    decision, event_type, reason = evaluate_access(
        policy=policy,
        request_org=payload.requestOrg,
        resource_type=payload.resourceType,
        purpose=payload.purpose,
    )

    policy_version = str(policy["version"]) if policy else "0"

    receipt = normalize_receipt(
        patient_pseudo_id=payload.patientPseudoId,
        event_type=event_type,
        policy_version=policy_version,
        validation_passed=True,
        decision=decision,
        request_org=payload.requestOrg,
        resource_type=payload.resourceType,
        purpose=payload.purpose,
    )

    fabric_result = create_receipt(receipt)

    return {
        "status": "ok",
        "decision": decision,
        "reason": reason,
        "policyVersion": policy_version,
        "receipt": receipt,
        "fabricResult": fabric_result,
    }
