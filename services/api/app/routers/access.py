from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool
from app.clients.fabric import get_patient_timeline
from app.services.signed_requests import SignedEnvelope
from app.routers.consent import execute_signed

router = APIRouter()
@router.post("/access-request")
async def access_request(payload: SignedEnvelope, request: Request):
    return await execute_signed(payload,request,"ACCESS_EVALUATE")

@router.get("/publications/{patient}")
async def publications(patient: str, request: Request):
    if patient not in request.state.user.get("patients",[]):
        raise HTTPException(status_code=403,detail="Patient outside enrolled scope")
    try:
        rows = await run_in_threadpool(get_patient_timeline,patient)
    except Exception as error:
        raise HTTPException(status_code=503,detail="Ledger query unavailable") from error
    keys = ("id","patientPseudoId","resourceType","bundleCID","fileCID","txTimestamp","txId")
    return {"publications":[{k:row.get(k) for k in keys} for row in rows
                            if row.get("docType") == "PublishReceipt" and row.get("eventType") == "PUBLISH" and row.get("validationPassed") is True]}
