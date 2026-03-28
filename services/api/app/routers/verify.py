from fastapi import APIRouter
import httpx
from app.clients.ipfs import stat_cid, gateway_url_for_cid

router = APIRouter()


@router.get("/verify-cid/{cid}")
async def verify_cid(cid: str):
    try:
        stat = await stat_cid(cid)
        return {
            "cid": cid,
            "exists": True,
            "key": stat.get("Key"),
            "size": stat.get("Size"),
            "gatewayUrl": gateway_url_for_cid(cid),
            "rpcChecked": True,
        }
    except httpx.HTTPStatusError as e:
        detail = ""
        try:
            detail = e.response.text
        except Exception:
            detail = str(e)

        return {
            "cid": cid,
            "exists": False,
            "error": detail,
            "gatewayUrl": gateway_url_for_cid(cid),
            "rpcChecked": True,
        }
