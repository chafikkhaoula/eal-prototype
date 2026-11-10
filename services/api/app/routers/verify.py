import json
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool
from app.clients.fabric import read_receipt

from app.clients.ipfs import (
    cat_cid,
    compute_cid_for_bytes,
    gateway_url_for_cid,
    stat_cid,
)

router = APIRouter()


def _safe_text(content: bytes) -> str | None:
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _summarize_bundle(data: dict[str, Any]) -> dict[str, Any]:
    entries = data.get("entry", []) if isinstance(data.get("entry"), list) else []
    resources: list[dict[str, Any]] = []
    counts: dict[str, int] = {}

    for entry in entries:
        resource = entry.get("resource", {}) if isinstance(entry, dict) else {}
        rtype = resource.get("resourceType", "Unknown")
        counts[rtype] = counts.get(rtype, 0) + 1

        summary: dict[str, Any] = {"resourceType": rtype}

        if rtype == "Patient":
            summary["id"] = resource.get("id")
            names = resource.get("name", [])
            if names and isinstance(names, list):
                summary["name"] = names[0].get("text") or " ".join(
                    names[0].get("given", []) + [names[0].get("family", "")]
                ).strip()
            summary["gender"] = resource.get("gender")
            summary["birthDate"] = resource.get("birthDate")

        elif rtype == "Observation":
            code = (resource.get("code") or {}).get("coding", [{}])[0] if isinstance(resource.get("code"), dict) else {}
            summary["code"] = code.get("code")
            summary["display"] = code.get("display")
            vq = resource.get("valueQuantity", {})
            if isinstance(vq, dict):
                summary["value"] = vq.get("value")
                summary["unit"] = vq.get("unit")
            summary["effectiveDateTime"] = resource.get("effectiveDateTime")

        elif rtype == "Condition":
            code = (resource.get("code") or {}).get("coding", [{}])[0] if isinstance(resource.get("code"), dict) else {}
            summary["code"] = code.get("code")
            summary["display"] = code.get("display")
            summary["clinicalStatus"] = ((resource.get("clinicalStatus") or {}).get("coding", [{}])[0] or {}).get("code")

        elif rtype == "DocumentReference":
            summary["status"] = resource.get("status")
            summary["description"] = resource.get("description")
            content_list = resource.get("content", [])
            if content_list and isinstance(content_list, list):
                attachment = content_list[0].get("attachment", {})
                summary["contentType"] = attachment.get("contentType")
                summary["url"] = attachment.get("url")

        resources.append(summary)

    return {
        "resourceCount": len(entries),
        "resourceTypes": sorted(counts.keys()),
        "counts": counts,
        "resources": resources[:20],
    }


@router.get("/verify-cid/{cid}")
async def verify_cid(cid: str):
    stat_succeeded = False

    try:
        stat = await stat_cid(cid)
        stat_succeeded = True

        content = await cat_cid(cid)
        computed_cid = await compute_cid_for_bytes(content)

        integrity_verified = computed_cid == cid

        return {
            "cid": cid,
            "recordedCid": cid,
            "computedCid": computed_cid,
            "exists": True,
            "integrityVerified": integrity_verified,
            "verificationStatus": (
                "MATCH" if integrity_verified else "MISMATCH"
            ),
            "key": stat.get("Key"),
            "size": stat.get("Size"),
            "contentSize": len(content),
            "gatewayUrl": gateway_url_for_cid(cid),
            "rpcChecked": True,
        }

    except httpx.HTTPStatusError as e:
        try:
            detail = e.response.text
        except Exception:
            detail = str(e)

        return {
            "cid": cid,
            "recordedCid": cid,
            "computedCid": None,
            "exists": stat_succeeded,
            "integrityVerified": False,
            "verificationStatus": "UNAVAILABLE",
            "error": detail,
            "gatewayUrl": gateway_url_for_cid(cid),
            "rpcChecked": True,
        }

    except (httpx.RequestError, ValueError) as e:
        return {
            "cid": cid,
            "recordedCid": cid,
            "computedCid": None,
            "exists": stat_succeeded,
            "integrityVerified": False,
            "verificationStatus": "ERROR",
            "error": str(e),
            "gatewayUrl": gateway_url_for_cid(cid),
            "rpcChecked": True,
        }


@router.get("/view-cid/{cid}")
async def view_cid(cid: str):
    stat = await stat_cid(cid)
    content = await cat_cid(cid)

    response: dict[str, Any] = {
        "cid": cid,
        "gatewayUrl": gateway_url_for_cid(cid),
        "size": stat.get("Size"),
        "kind": "binary",
    }

    text = _safe_text(content)
    if text is None:
        response["summary"] = {
            "message": "Binary content detected. Use the gateway URL for direct retrieval if authorized."
        }
        return response

    response["previewText"] = text[:500]
    response["fullText"] = text

    try:
        data = json.loads(text)
    except Exception:
        response["kind"] = "text"
        response["summary"] = {
            "message": "Plain text content detected."
        }
        return response

    if isinstance(data, dict) and data.get("resourceType") == "Bundle":
        response["kind"] = "fhir_bundle"
        response["summary"] = _summarize_bundle(data)
        response["rawJson"] = data
        return response

    if isinstance(data, dict):
        response["kind"] = "json"
        response["summary"] = {
            "keys": sorted(list(data.keys()))[:20],
            "message": "JSON content detected."
        }
        response["rawJson"] = data
        return response

    response["kind"] = "json"
    response["summary"] = {"message": "JSON array or scalar content detected."}
    response["rawJson"] = data
    return response

@router.get("/verify-receipt/{receipt_id}")
async def verify_receipt(receipt_id: str, request: Request, targetPart: str = "bundle"):
    if targetPart not in {"file","bundle"}:
        raise HTTPException(status_code=400,detail="Select file or bundle")
    try:
        receipt = await run_in_threadpool(read_receipt,receipt_id)
    except Exception as error:
        raise HTTPException(status_code=503,detail="Publication receipt unavailable") from error
    if receipt.get("docType") != "PublishReceipt" or receipt.get("eventType") != "PUBLISH" or receipt.get("validationPassed") is not True:
        raise HTTPException(status_code=400,detail="A validated publication receipt is required")
    if receipt.get("patientPseudoId") not in request.state.user.get("patients",[]):
        raise HTTPException(status_code=403,detail="Patient outside enrolled scope")
    cid = receipt.get("fileCID" if targetPart == "file" else "bundleCID")
    if not cid:
        raise HTTPException(status_code=400,detail="Receipt has no selected content part")
    result = await verify_cid(cid)
    return {**result,"receiptId":receipt_id,"patientPseudoId":receipt["patientPseudoId"],"targetPart":targetPart,
            "associationVerified":True,"txId":receipt.get("txId")}
