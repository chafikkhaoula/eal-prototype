from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool
from cryptography.exceptions import InvalidSignature
from app.clients.fabric import get_active_consent_policy, read_receipt
from app.services.demo_patients import is_demo_patient
from app.services.signed_requests import (SignedEnvelope, SignedServiceUnavailable, SignedConflict, SignedConsentRequired,
                                         SignedOutcomeUnknown, load_registry, verify_envelope, submit_signed)

router = APIRouter()

async def execute_signed(envelope, request, operation):
    try:
        body,actor,rid = verify_envelope(envelope,request.state.user,operation)
        patient = body["patientPseudoId"]
        if is_demo_patient(patient) and patient not in request.state.user["patients"]:
            raise PermissionError("Synthetic patient not allocated")
        if operation == "ACCESS_EVALUATE":
            try:
                published = await run_in_threadpool(read_receipt,body["parameters"]["publishReceiptId"])
            except Exception as error:
                if "does not exist" in str(error).lower():
                    raise HTTPException(status_code=404,detail={"code":"target_not_found","requestSent":False}) from error
                raise SignedServiceUnavailable("Publication query unavailable") from error
            p = body["parameters"]
            if (published.get("docType") != "PublishReceipt" or published.get("eventType") != "PUBLISH"
                or published.get("validationPassed") is not True or published.get("patientPseudoId") != body["patientPseudoId"]
                or not published.get("fileCID" if p["targetPart"] == "file" else "bundleCID")):
                raise ValueError("Publication does not match signed patient/content part")
        receipt = await run_in_threadpool(submit_signed,envelope,body,actor,rid)
        return {"status":"committed","receiptId":rid,"receipt":receipt,
                **{k:receipt.get(k) for k in ("patientPseudoId","decision","reason","policyVersion","requestOrg","publishReceiptId","targetCID")}}
    except (PermissionError,InvalidSignature) as error:
        raise HTTPException(status_code=403,detail={"code":"invalid_actor_proof","message":"Actor proof was not authorized"}) from error
    except SignedConsentRequired as error:
        raise HTTPException(status_code=409,detail={"code":"consent_required","message":str(error),"requestSent":False}) from error
    except SignedConflict as error:
        raise HTTPException(status_code=409,detail={"code":"policy_conflict","receiptId":error.receipt_id,"requestSent":True,"message":str(error)}) from error
    except SignedOutcomeUnknown as error:
        raise HTTPException(status_code=503,detail={"code":"outcome_unknown","receiptId":error.receipt_id,"message":str(error)}) from error
    except SignedServiceUnavailable as error:
        raise HTTPException(status_code=503,detail={"code":"service_unavailable","requestSent":False,"message":str(error)}) from error
    except (ValueError,TypeError,KeyError) as error:
        raise HTTPException(status_code=400,detail={"code":"request_rejected","requestSent":False,"message":str(error)}) from error
    except (OSError,RuntimeError) as error:
        raise HTTPException(status_code=503,detail={"code":"service_unavailable","requestSent":False,"message":"Identity or ledger service unavailable"}) from error

@router.post("/consent")
async def set_consent(payload: SignedEnvelope, request: Request):
    return await execute_signed(payload,request,"CONSENT_UPSERT")

@router.post("/consent/revoke")
async def revoke_patient_consent(payload: SignedEnvelope, request: Request):
    return await execute_signed(payload,request,"CONSENT_REVOKE")

@router.get("/consent/active/{patient}")
async def active_consent(patient: str, request: Request):
    if patient not in request.state.user.get("patients",[]):
        raise HTTPException(status_code=403,detail="Patient outside enrolled scope")
    try:
        policy = await run_in_threadpool(get_active_consent_policy,patient)
        actors, _ = await run_in_threadpool(load_registry)
    except Exception as error:
        raise HTTPException(status_code=503,detail="Ledger query unavailable") from error
    organizations = sorted({
        actor["organization"] for actor in actors.values()
        if actor["enabled"] and actor["role"] in {"Requester", "Admin"} and patient in actor["patients"]
    })
    return {"policy":policy,"version":policy["version"] if policy else 0,"requestingOrganizations":organizations}

@router.get("/requests/{receipt_id}")
async def signed_request_status(receipt_id: str, request: Request):
    try:
        receipt = await run_in_threadpool(read_receipt,receipt_id)
    except Exception as error:
        status = 404 if "does not exist" in str(error).lower() else 503
        raise HTTPException(status_code=status,detail={"status":"not_observed" if status == 404 else "unknown","receiptId":receipt_id}) from error
    if receipt.get("actorId") != request.state.user["actorId"]:
        raise HTTPException(status_code=403,detail="Receipt belongs to another actor")
    return {"status":"committed","receiptId":receipt_id,"receipt":receipt,"decision":receipt.get("decision")}
