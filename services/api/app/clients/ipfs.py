import json
import httpx
from app.core.config import settings


async def get_ipfs_version() -> dict:
    url = f"{settings.IPFS_API_URL}/api/v0/version"
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.post(url)
        response.raise_for_status()
        return response.json()


async def add_json(json_data: dict) -> dict:
    url = f"{settings.IPFS_API_URL}/api/v0/add"
    payload_bytes = json.dumps(json_data, separators=(",", ":")).encode("utf-8")
    files = {
        "file": ("bundle.json", payload_bytes, "application/json")
    }

    async with httpx.AsyncClient(timeout=60.0) as client:
        response = await client.post(url, files=files)
        response.raise_for_status()
        return response.json()


async def add_file_bytes(filename: str, content_type: str, content: bytes) -> dict:
    url = f"{settings.IPFS_API_URL}/api/v0/add"
    files = {
        "file": (filename, content, content_type)
    }

    async with httpx.AsyncClient(timeout=120.0) as client:
        response = await client.post(url, files=files)
        response.raise_for_status()
        return response.json()


async def stat_cid(cid: str) -> dict:
    url = f"{settings.IPFS_API_URL}/api/v0/block/stat"
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.post(url, params={"arg": cid})
        response.raise_for_status()
        return response.json()


async def cat_cid(cid: str) -> bytes:
    url = f"{settings.IPFS_API_URL}/api/v0/cat"
    async with httpx.AsyncClient(timeout=60.0) as client:
        response = await client.post(url, params={"arg": cid})
        response.raise_for_status()
        return response.content


def gateway_url_for_cid(cid: str) -> str:
    return f"{settings.IPFS_GATEWAY_URL}/ipfs/{cid}"
