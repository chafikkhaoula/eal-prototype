"""The Publish workspace can allocate a synthetic demo case."""
import sqlite3

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, UUID4
from starlette.concurrency import run_in_threadpool

from app.core.config import settings
from app.services.demo_patients import DemoPoolEmpty, DemoRegistryMismatch, generate_demo_patient

router = APIRouter()


class GenerateDemoPatient(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requestId: UUID4


@router.post("/demo-patients/generate")
async def new_patient(payload: GenerateDemoPatient, request: Request):
    if not settings.EAL_DEMO_PATIENTS_ENABLED:
        raise HTTPException(403, "Generate ID is available only in the configured synthetic demo.")
    user = request.state.user
    try:
        patient = await run_in_threadpool(generate_demo_patient, user, str(payload.requestId))
    except PermissionError as exc:
        raise HTTPException(403, "This account cannot generate a synthetic patient.") from exc
    except DemoPoolEmpty as exc:
        raise HTTPException(409, "No unused synthetic IDs are available for this account. Ask the operator to extend the demo pool.") from exc
    except DemoRegistryMismatch as exc:
        raise HTTPException(503, "The active Fabric registry does not match the demo patient setup.") from exc
    except (RuntimeError, OSError, ValueError, KeyError, sqlite3.Error) as exc:
        raise HTTPException(503, "The synthetic patient service is unavailable. Retry the same request.") from exc
    return {"patientPseudoId": patient, "organizationId": user["organization"]}
