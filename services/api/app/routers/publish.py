from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool
from app.models.publish import PublishObservationRequest
from app.services.bundle_builder import build_publish_observation_bundle
from app.clients.hapi import validate_bundle, submit_transaction_bundle
from app.clients.ipfs import add_json
from app.services.publish_evidence import write_bundle_anchor

router = APIRouter()

def authorize_publication(request, patient, organization):
    user = request.state.user
    if patient not in user.get("patients", []) or organization != user.get("organization"):
        raise HTTPException(status_code=403, detail="Publication differs from enrolled patient or institution scope")


def validation_has_errors(operation_outcome: dict) -> bool:
    issues = operation_outcome.get("issue", [])
    for issue in issues:
        severity = issue.get("severity", "").lower()
        if severity in {"error", "fatal"}:
            return True
    return False


@router.post("/publish-event")
async def publish_event(payload: PublishObservationRequest, request: Request):
    authorize_publication(request, payload.patientPseudoId, payload.organizationId)
    bundle = build_publish_observation_bundle(payload)

    validation_result = await validate_bundle(bundle)
    if validation_has_errors(validation_result):
        raise HTTPException(
            status_code=400,
            detail={
                "message": "FHIR validation failed",
                "operationOutcome": validation_result,
            },
        )

    transaction_result = None
    if payload.submitToFhir:
        transaction_result = await submit_transaction_bundle(bundle)

    ipfs_result = await add_json(bundle)
    bundle_cid = ipfs_result.get("Hash")

    receipt = await run_in_threadpool(
        write_bundle_anchor,
        patient_pseudo_id=payload.patientPseudoId,
        bundle_cid=bundle_cid,
        resource_type="Observation",
        purpose=payload.purpose,
    )

    return {
        "status": "committed",
        "validationPassed": True,
        "bundleCID": bundle_cid,
        "bundleSize": ipfs_result.get("Size"),
        "submittedToFhir": payload.submitToFhir,
        "transactionResponse": transaction_result,
        "operationOutcome": validation_result,
        "receipt": receipt,
        "bundle": bundle,
    }
