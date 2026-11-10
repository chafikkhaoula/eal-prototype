from fastapi import APIRouter, File, Form, HTTPException, UploadFile, Request
from starlette.concurrency import run_in_threadpool
from app.clients.hapi import submit_transaction_bundle, validate_bundle
from app.clients.ipfs import add_file_bytes, add_json, compute_cid_for_bytes
from app.services.bundle_builder import build_publish_document_bundle
from app.services.publish_evidence import write_bundle_anchor, write_file_anchor
from app.services.clinical_catalog import validate_document_fields, validate_gender, validate_purpose
from app.services.upload_security import UploadValidationError, validate_upload
from app.routers.publish import authorize_publication

router = APIRouter()


async def read_secure_upload(file: UploadFile):
    try:
        return await validate_upload(file)
    except UploadValidationError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.detail,
        ) from exc


def validation_has_errors(operation_outcome: dict) -> bool:
    issues = operation_outcome.get("issue", [])
    for issue in issues:
        severity = issue.get("severity", "").lower()
        if severity in {"error", "fatal"}:
            return True
    return False


@router.post("/ipfs/add-file")
async def ipfs_add_file(file: UploadFile = File(...)):
    upload = await read_secure_upload(file)

    result = await add_file_bytes(
        upload.safe_filename,
        upload.content_type,
        upload.content,
    )

    return {
        "status": "stored",
        "name": result.get("Name"),
        "originalFileName": upload.original_filename,
        "storedFileName": upload.safe_filename,
        "fileCID": result.get("Hash"),
        "size": result.get("Size"),
        "contentType": upload.content_type,
        "ipfsUri": f"ipfs://{result.get('Hash')}",
    }


@router.post("/publish-document")
async def publish_document(
    request: Request,
    patientPseudoId: str = Form(...),
    patientGender: str | None = Form(None),
    patientBirthDate: str | None = Form(None),
    organizationId: str = Form(...),
    purpose: str = Form(...),
    documentTypeCode: str = Form(...),
    documentTypeSystem: str = Form(...),
    documentTypeDisplay: str = Form(...),
    documentDate: str = Form(...),
    description: str | None = Form(None),
    submitToFhir: bool = Form(True),
    file: UploadFile = File(...),
):
    authorize_publication(request, patientPseudoId, organizationId)
    try:
        validate_gender(patientGender)
        validate_purpose(purpose)
        validate_document_fields(
            code=documentTypeCode,
            system=documentTypeSystem,
            display=documentTypeDisplay,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    upload = await read_secure_upload(file)

    # Hash-only calculation adds/pins no clinical content before validation.
    file_cid = await compute_cid_for_bytes(upload.content)

    bundle = build_publish_document_bundle(
        patient_pseudo_id=patientPseudoId,
        patient_gender=patientGender,
        patient_birth_date=patientBirthDate,
        organization_id=organizationId,
        purpose=purpose,
        document_type_system=documentTypeSystem,
        document_type_code=documentTypeCode,
        document_type_display=documentTypeDisplay,
        document_date=documentDate,
        file_cid=file_cid,
        filename=upload.safe_filename,
        content_type=upload.content_type,
        description=description,
    )

    validation_result = await validate_bundle(bundle)
    if validation_has_errors(validation_result):
        raise HTTPException(
            status_code=400,
            detail={
                "message": "FHIR validation failed",
                "operationOutcome": validation_result,
            },
        )

    file_result = await add_file_bytes(upload.safe_filename, upload.content_type, upload.content)
    if file_result.get("Hash") != file_cid:
        raise HTTPException(status_code=502, detail="Stored file CID differs from the validated reference")

    transaction_result = None
    if submitToFhir:
        transaction_result = await submit_transaction_bundle(bundle)

    bundle_result = await add_json(bundle)
    bundle_cid = bundle_result.get("Hash")

    file_receipt = await run_in_threadpool(
        write_file_anchor,
        patient_pseudo_id=patientPseudoId,
        file_cid=file_cid,
        resource_type="DocumentReference",
        purpose=purpose,
    )

    bundle_receipt = await run_in_threadpool(
        write_bundle_anchor,
        patient_pseudo_id=patientPseudoId,
        bundle_cid=bundle_cid,
        resource_type="DocumentReference",
        purpose=purpose,
    )

    return {
        "status": "committed",
        "validationPassed": True,
        "fileCID": file_cid,
        "bundleCID": bundle_cid,
        "originalFileName": upload.original_filename,
        "storedFileName": upload.safe_filename,
        "contentType": upload.content_type,
        "fileSize": file_result.get("Size"),
        "bundleSize": bundle_result.get("Size"),
        "submittedToFhir": submitToFhir,
        "transactionResponse": transaction_result,
        "operationOutcome": validation_result,
        "fileReceipt": file_receipt,
        "bundleReceipt": bundle_receipt,
        "bundle": bundle,
    }
