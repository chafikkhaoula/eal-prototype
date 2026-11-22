from asyncio import gather
from datetime import datetime, timezone
import re

import httpx
from cryptography.exceptions import InvalidSignature
from fastapi import APIRouter, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from app.clients.fabric import get_active_consent_policy, get_patient_timeline, read_receipt
from app.clients.ipfs import cat_cid
from app.core.config import settings
from app.routers.consent import execute_signed
from app.services.signed_requests import SignedEnvelope, receipt_matches, strict_loads, verify_envelope
from app.services.upload_security import MAX_UPLOAD_BYTES, detect_media_type

router = APIRouter()


@router.post("/access-request")
async def access_request(payload: SignedEnvelope, request: Request):
    return await execute_signed(payload, request, "ACCESS_EVALUATE")


def check_scope(user: dict, patient: str):
    if patient not in user.get("patients", []):
        raise HTTPException(status_code=403, detail="Patient outside enrolled scope")


def publication_rows(rows: list[dict], patient: str) -> list[dict]:
    return [
        row for row in rows
        if (row.get("patientPseudoId") == patient
            and row.get("docType") == "PublishReceipt" and row.get("eventType") == "PUBLISH"
            and row.get("validationPassed") is True)
    ]


@router.get("/publications/{patient}")
async def publications(patient: str, request: Request):
    check_scope(request.state.user, patient)
    try:
        rows = await run_in_threadpool(get_patient_timeline, patient)
    except Exception as error:
        raise HTTPException(status_code=503, detail="Ledger query unavailable") from error
    keys = ("id", "patientPseudoId", "resourceType", "bundleCID", "fileCID", "txTimestamp", "txId")
    return {"publications": [{k: row.get(k) for k in keys} for row in publication_rows(rows, patient)]}


@router.get("/access/workspace/{patient}")
async def access_workspace(patient: str, request: Request):
    check_scope(request.state.user, patient)
    try:
        rows, policy = await gather(
            run_in_threadpool(get_patient_timeline, patient),
            run_in_threadpool(get_active_consent_policy, patient),
        )
    except Exception as error:
        raise HTTPException(status_code=503, detail="Could not load the published records and sharing status") from error
    return {
        "policyStatus": "missing" if policy is None else ("saved" if policy["enabled"] else "revoked"),
        "contentDeliveryEnabled": settings.EAL_CONTROLLED_CONTENT_ENABLED,
        "publications": [
            {
                "id": row["id"], "resourceType": row["resourceType"], "publishedAt": row["txTimestamp"],
                "parts": [part for part, key in (("file", "fileCID"), ("bundle", "bundleCID")) if row.get(key)],
            }
            for row in publication_rows(rows, patient)
        ],
    }


def deny_download():
    raise HTTPException(status_code=403, detail="Request access to this publication again to download it")


def read_grant(receipt_id: str, user: dict):
    if not re.fullmatch(r"signed-[0-9a-f]{64}", receipt_id):
        deny_download()
    try:
        receipt = read_receipt(receipt_id)
    except (ValueError, RuntimeError, OSError) as error:
        if "does not exist" in str(error).lower():
            deny_download()
        raise HTTPException(status_code=503, detail="Could not check the access receipt") from error
    if (
        not isinstance(receipt, dict)
        or receipt.get("decision") != "GRANTED"
        or receipt.get("actorId") != user.get("actorId")
        or receipt.get("patientPseudoId") not in user.get("patients", [])
    ):
        deny_download()
    try:
        envelope = SignedEnvelope(body=receipt["signedRequestJSON"], signature=receipt["actorSignature"])
        body, actor, expected_id = verify_envelope(envelope, user, "ACCESS_EVALUATE")
        if receipt_id != expected_id or not receipt_matches(receipt, envelope, body, actor, expected_id):
            deny_download()
        return receipt, body
    except (InvalidSignature, ValueError, TypeError, KeyError, PermissionError, RuntimeError, OSError):
        deny_download()


def check_current_policy(receipt: dict, body: dict):
    try:
        policy = get_active_consent_policy(body["patientPseudoId"])
    except Exception as error:
        raise HTTPException(status_code=503, detail="Could not check the current sharing rule") from error
    try:
        if (
            not policy or policy.get("enabled") is not True
            or policy != strict_loads(receipt["policySnapshotJSON"])
        ):
            deny_download()
        now = datetime.now(timezone.utc)
        expires = datetime.fromisoformat(body["expiresAt"].replace("Z", "+00:00"))
        if now > expires:
            deny_download()
        for key, is_violation in (
            ("validFrom", lambda bound: now < bound), ("validUntil", lambda bound: now > bound),
        ):
            if policy[key] and is_violation(datetime.fromisoformat(policy[key].replace("Z", "+00:00"))):
                deny_download()
    except (ValueError, TypeError, KeyError):
        deny_download()


@router.get("/access/receipts/{receipt_id}/content")
async def download_access_content(receipt_id: str, request: Request):
    if not settings.EAL_CONTROLLED_CONTENT_ENABLED:
        raise HTTPException(status_code=404, detail="Controlled file delivery is not enabled")
    receipt, body = await run_in_threadpool(read_grant, receipt_id, request.state.user)
    await run_in_threadpool(check_current_policy, receipt, body)
    try:
        contents = await cat_cid(receipt["targetCID"], max_bytes=MAX_UPLOAD_BYTES)
    except (httpx.HTTPError, ValueError) as error:
        raise HTTPException(status_code=503, detail="The approved content is unavailable") from error
    # Recheck after fetching so a policy change during the storage read prevents release.
    await run_in_threadpool(check_current_policy, receipt, body)
    is_bundle = body["parameters"]["targetPart"] == "bundle"
    media = "application/fhir+json" if is_bundle else detect_media_type(contents) or "application/octet-stream"
    extension = {"application/fhir+json": "json", "application/pdf": "pdf", "image/png": "png",
                 "image/jpeg": "jpg"}.get(media, "bin")
    return Response(
        content=contents, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="eal-publication.{extension}"',
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
