from fastapi import APIRouter
from app.clients.hapi import get_fhir_metadata
from app.clients.ipfs import get_ipfs_version

router = APIRouter()


@router.get("/health")
async def health():
    return {"status": "ok"}


@router.get("/health/fhir")
async def health_fhir():
    data = await get_fhir_metadata()
    return {
        "status": "ok",
        "resourceType": data.get("resourceType"),
        "fhirVersion": data.get("fhirVersion"),
    }


@router.get("/health/ipfs")
async def health_ipfs():
    data = await get_ipfs_version()
    return {
        "status": "ok",
        "version": data.get("Version"),
        "commit": data.get("Commit"),
    }
