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


async def compute_cid_for_bytes(content: bytes) -> str:
    """Recompute a UnixFS CID without storing or pinning the content."""
    url = f"{settings.IPFS_API_URL}/api/v0/add"

    files = {
        "file": (
            "verification.bin",
            content,
            "application/octet-stream",
        )
    }

    params = {
        "only-hash": "true",
        "pin": "false",
    }

    async with httpx.AsyncClient(timeout=120.0) as client:
        response = await client.post(
            url,
            params=params,
            files=files,
        )
        response.raise_for_status()
        result = response.json()

    computed_cid = result.get("Hash")

    if not isinstance(computed_cid, str) or not computed_cid:
        raise ValueError(
            "IPFS did not return a valid recomputed CID"
        )

    return computed_cid


async def stat_cid(cid: str) -> dict:
    url = f"{settings.IPFS_API_URL}/api/v0/block/stat"
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.post(url, params={"arg": cid})
        response.raise_for_status()
        return response.json()


async def cat_cid(cid: str, *, max_bytes: int | None = None) -> bytes:
    url = f"{settings.IPFS_API_URL}/api/v0/cat"
    async with httpx.AsyncClient(timeout=60.0) as client:
        if max_bytes is not None:
            body = bytearray()
            async with client.stream("POST", url, params={"arg": cid}) as response:
                response.raise_for_status()
                async for chunk in response.aiter_bytes(64 * 1024):
                    if len(body) + len(chunk) > max_bytes:
                        raise ValueError("Stored content exceeds the delivery limit")
                    body.extend(chunk)
            return bytes(body)
        response = await client.post(url, params={"arg": cid})
        response.raise_for_status()
        return response.content


def gateway_url_for_cid(cid: str) -> str:
    return f"{settings.IPFS_GATEWAY_URL}/ipfs/{cid}"
