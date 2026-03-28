import httpx
from app.core.config import settings


async def get_fhir_metadata() -> dict:
    url = f"{settings.HAPI_BASE_URL}/metadata"
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.get(
            url,
            headers={"Accept": "application/fhir+json"},
            params={"_pretty": "true"},
        )
        response.raise_for_status()
        return response.json()


async def validate_bundle(bundle: dict) -> dict:
    url = f"{settings.HAPI_BASE_URL}/Bundle/$validate"
    async with httpx.AsyncClient(timeout=60.0) as client:
        response = await client.post(
            url,
            headers={
                "Accept": "application/fhir+json",
                "Content-Type": "application/fhir+json",
            },
            params={
                "profile": settings.PROFILE_URL
            },
            json=bundle,
        )
        response.raise_for_status()
        return response.json()


async def submit_transaction_bundle(bundle: dict) -> dict:
    url = settings.HAPI_BASE_URL
    async with httpx.AsyncClient(timeout=60.0) as client:
        response = await client.post(
            url,
            headers={
                "Accept": "application/fhir+json",
                "Content-Type": "application/fhir+json",
            },
            json=bundle,
        )
        response.raise_for_status()
        return response.json()
