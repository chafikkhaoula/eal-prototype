from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool
from app.models.publish import PublishObservationRequest
from app.services.bundle_builder import build_publish_observation_bundle
from app.clients.hapi import validate_bundle, submit_transaction_bundle
from app.clients.ipfs import add_json
from app.services.publish_evidence import write_bundle_anchor
from app.services.evidence import normalize_receipt
from app.services.receipt_queue import enqueue_receipt, flush_queue, receipt_status
from app.services.consent_store import get_consent_policy
from app.clients.fabric import create_receipt, read_receipt
from app.routers.publish import authorize_publication

router = APIRouter()


def validation_has_errors(operation_outcome: dict) -> bool:
    issues = operation_outcome.get("issue", [])
    for issue in issues:
        severity = issue.get("severity", "").lower()
        if severity in {"error", "fatal"}:
            return True
    return False


def _policy_version_for_patient(patient_pseudo_id: str) -> str:
    return "0"  # A publication does not assert an access/consent decision.


@router.post("/publish-event-async")
async def publish_event_async(payload: PublishObservationRequest, request: Request):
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

    queued_receipt = normalize_receipt(
        patient_pseudo_id=payload.patientPseudoId,
        event_type="PUBLISH",
        policy_version=await run_in_threadpool(
            _policy_version_for_patient,
            payload.patientPseudoId,
        ),
        validation_passed=True,
        bundle_cid=bundle_cid,
        resource_type="Observation",
        purpose=payload.purpose,
    )

    queue_result = enqueue_receipt(queued_receipt)

    return {
        "status": "pending",
        "mode": "async",
        "validationPassed": True,
        "bundleCID": bundle_cid,
        "bundleSize": ipfs_result.get("Size"),
        "submittedToFhir": payload.submitToFhir,
        "transactionResponse": transaction_result,
        "operationOutcome": validation_result,
        "queuedReceipt": queued_receipt,
        "queue": queue_result,
        "bundle": bundle,
    }


@router.post("/flush")
async def flush():
    result = await run_in_threadpool(
        flush_queue,
        create_receipt,
        read_receipt,
    )
    return {
        "status": "ok",
        "mode": "flush",
        **result,
    }

@router.get("/queue/receipts/{receipt_id}")
async def queued_receipt_status(receipt_id: str, request: Request):
    result = await run_in_threadpool(receipt_status,receipt_id)
    if not result:
        raise HTTPException(status_code=404,detail="Queued receipt not found")
    if request.state.user["role"] not in {"Admin","Researcher"} and result["patientPseudoId"] not in request.state.user.get("patients",[]):
        raise HTTPException(status_code=403,detail="Patient outside enrolled scope")
    return result
