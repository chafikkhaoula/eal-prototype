from fastapi import APIRouter, HTTPException
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel

from app.models.consent import ConsentRequest
from app.services.consent_store import revoke_consent, upsert_consent_policy
from app.services.atomic_consent import ConsentConflictError, ConsentOutcomeUnknown

router = APIRouter()


class ConsentRevokeRequest(BaseModel):
    patientPseudoId: str


def _response(result):
    policy = result["policy"]
    return {
        "status": "ok", "consentState": "ledger", "policy": policy,
        "receipt": result["receipt"], "fabricResult": result["fabricResult"],
        **{key: policy.get(key) for key in ["patientPseudoId", "version", "updatedAt", "purpose", "enabled",
                                         "allowedOrgs", "resourceTypes", "validFrom", "validUntil"]},
    }


def _http_error(error):
    if isinstance(error, ConsentConflictError):
        return HTTPException(status_code=409, detail={"raw": str(error), "receiptId": error.receipt_id,
                                                     "code": "consent_version_conflict"})
    if isinstance(error, ConsentOutcomeUnknown):
        return HTTPException(status_code=503, detail={"raw": str(error), "receiptId": error.receipt_id,
                                                     "code": "consent_outcome_unknown"})
    if isinstance(error, ValueError):
        return HTTPException(status_code=400, detail=str(error))
    return HTTPException(status_code=500, detail={"raw": str(error)})


@router.post("/consent")
async def set_consent(payload: ConsentRequest):
    try:
        result = await run_in_threadpool(upsert_consent_policy, payload.model_dump())
        return _response(result)
    except Exception as error:
        raise _http_error(error) from error


@router.post("/consent/revoke")
async def revoke_patient_consent(payload: ConsentRevokeRequest):
    try:
        result = await run_in_threadpool(revoke_consent, payload.patientPseudoId)
        return _response(result)
    except Exception as error:
        raise _http_error(error) from error
