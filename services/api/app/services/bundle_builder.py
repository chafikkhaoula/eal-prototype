import uuid
from app.models.publish import PublishObservationRequest


PSEUDO_ID_SYSTEM = "https://eal.local/pseudo-id"
IPFS_CID_SYSTEM = "https://eal.local/ipfs-cid"


def _build_patient_resource(
    patient_pseudo_id: str,
    patient_gender: str | None = None,
    patient_birth_date: str | None = None,
) -> dict:
    patient_resource = {
        "resourceType": "Patient",
        "identifier": [
            {
                "system": PSEUDO_ID_SYSTEM,
                "value": patient_pseudo_id
            }
        ]
    }

    if patient_gender:
        patient_resource["gender"] = patient_gender

    if patient_birth_date:
        patient_resource["birthDate"] = patient_birth_date

    return patient_resource


def build_publish_observation_bundle(payload: PublishObservationRequest) -> dict:
    patient_full_url = f"urn:uuid:{uuid.uuid4()}"
    observation_full_url = f"urn:uuid:{uuid.uuid4()}"

    patient_resource = _build_patient_resource(
        patient_pseudo_id=payload.patientPseudoId,
        patient_gender=payload.patientGender,
        patient_birth_date=payload.patientBirthDate,
    )

    observation_resource = {
        "resourceType": "Observation",
        "status": "final",
        "code": {
            "coding": [
                {
                    "system": payload.observationSystem,
                    "code": payload.observationCode,
                    "display": payload.observationDisplay
                }
            ],
            "text": payload.observationDisplay
        },
        "subject": {
            "reference": patient_full_url
        },
        "effectiveDateTime": payload.effectiveDateTime,
        "valueQuantity": {
            "value": payload.valueQuantity.value,
            "unit": payload.valueQuantity.unit,
            "system": payload.valueQuantity.system,
            "code": payload.valueQuantity.code
        },
        "note": [
            {
                "text": f"organization={payload.organizationId}; purpose={payload.purpose}"
            }
        ]
    }

    return {
        "resourceType": "Bundle",
        "type": "transaction",
        "entry": [
            {
                "fullUrl": patient_full_url,
                "resource": patient_resource,
                "request": {
                    "method": "POST",
                    "url": "Patient"
                }
            },
            {
                "fullUrl": observation_full_url,
                "resource": observation_resource,
                "request": {
                    "method": "POST",
                    "url": "Observation"
                }
            }
        ]
    }


def build_publish_document_bundle(
    *,
    patient_pseudo_id: str,
    patient_gender: str | None,
    patient_birth_date: str | None,
    organization_id: str,
    purpose: str,
    document_type_system: str,
    document_type_code: str,
    document_type_display: str,
    document_date: str,
    file_cid: str,
    filename: str,
    content_type: str,
    description: str | None = None,
) -> dict:
    patient_full_url = f"urn:uuid:{uuid.uuid4()}"
    document_reference_full_url = f"urn:uuid:{uuid.uuid4()}"

    patient_resource = _build_patient_resource(
        patient_pseudo_id=patient_pseudo_id,
        patient_gender=patient_gender,
        patient_birth_date=patient_birth_date,
    )

    document_reference_resource = {
        "resourceType": "DocumentReference",
        "status": "current",
        "identifier": [
            {
                "system": IPFS_CID_SYSTEM,
                "value": file_cid
            }
        ],
        "type": {
            "coding": [
                {
                    "system": document_type_system,
                    "code": document_type_code,
                    "display": document_type_display
                }
            ],
            "text": document_type_display
        },
        "subject": {
            "reference": patient_full_url
        },
        "date": document_date,
        "description": description or f"{document_type_display} uploaded by {organization_id} for {purpose}",
        "content": [
            {
                "attachment": {
                    "contentType": content_type,
                    "url": f"ipfs://{file_cid}",
                    "title": filename,
                    "creation": document_date
                }
            }
        ]
    }

    return {
        "resourceType": "Bundle",
        "type": "transaction",
        "entry": [
            {
                "fullUrl": patient_full_url,
                "resource": patient_resource,
                "request": {
                    "method": "POST",
                    "url": "Patient"
                }
            },
            {
                "fullUrl": document_reference_full_url,
                "resource": document_reference_resource,
                "request": {
                    "method": "POST",
                    "url": "DocumentReference"
                }
            }
        ]
    }
