from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from starlette.concurrency import run_in_threadpool
from app.clients.hapi import submit_transaction_bundle, validate_bundle
from app.clients.ipfs import add_file_bytes, add_json
from app.services.bundle_builder import build_publish_document_bundle
from app.services.publish_evidence import write_bundle_anchor, write_file_anchor
from app.services.clinical_catalog import validate_document_fields, validate_gender, validate_purpose

router = APIRouter()


def validation_has_errors(operation_outcome: dict) -> bool:
    issues = operation_outcome.get("issue", [])
    for issue in issues:
        severity = issue.get("severity", "").lower()
        if severity in {"error", "fatal"}:
            return True
    return False


@router.post("/ipfs/add-file")
async def ipfs_add_file(file: UploadFile = File(...)):
    file_bytes = await file.read()
    filename = file.filename or "upload.bin"
    content_type = file.content_type or "application/octet-stream"

    result = await add_file_bytes(filename, content_type, file_bytes)

    return {
        "status": "ok",
        "name": result.get("Name"),
        "fileCID": result.get("Hash"),
        "size": result.get("Size"),
        "contentType": content_type,
        "ipfsUri": f"ipfs://{result.get('Hash')}",
    }


@router.post("/publish-document")
async def publish_document(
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

    file_bytes = await file.read()
    filename = file.filename or "upload.bin"
    content_type = file.content_type or "application/octet-stream"

    file_result = await add_file_bytes(filename, content_type, file_bytes)
    file_cid = file_result.get("Hash")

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
        filename=filename,
        content_type=content_type,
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
        "status": "ok",
        "validationPassed": True,
        "fileCID": file_cid,
        "bundleCID": bundle_cid,
        "fileSize": file_result.get("Size"),
        "bundleSize": bundle_result.get("Size"),
        "submittedToFhir": submitToFhir,
        "transactionResponse": transaction_result,
        "operationOutcome": validation_result,
        "fileReceipt": file_receipt,
        "bundleReceipt": bundle_receipt,
        "bundle": bundle,
    }
