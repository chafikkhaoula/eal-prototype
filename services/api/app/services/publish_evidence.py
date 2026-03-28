from app.clients.fabric import create_receipt
from app.services.consent_store import get_consent_policy
from app.services.evidence import normalize_receipt


def _policy_version_for_patient(patient_pseudo_id: str) -> str:
    policy = get_consent_policy(patient_pseudo_id)
    if not policy:
        return "0"
    return str(policy["version"])


def write_bundle_anchor(
    *,
    patient_pseudo_id: str,
    bundle_cid: str,
    resource_type: str,
    purpose: str,
) -> dict:
    receipt = normalize_receipt(
        patient_pseudo_id=patient_pseudo_id,
        event_type="CID_ANCHOR",
        policy_version=_policy_version_for_patient(patient_pseudo_id),
        validation_passed=True,
        bundle_cid=bundle_cid,
        resource_type=resource_type,
        purpose=purpose,
    )
    create_receipt(receipt)
    return receipt


def write_file_anchor(
    *,
    patient_pseudo_id: str,
    file_cid: str,
    resource_type: str,
    purpose: str,
) -> dict:
    receipt = normalize_receipt(
        patient_pseudo_id=patient_pseudo_id,
        event_type="FILE_CID_ANCHOR",
        policy_version=_policy_version_for_patient(patient_pseudo_id),
        validation_passed=True,
        file_cid=file_cid,
        resource_type=resource_type,
        purpose=purpose,
    )
    create_receipt(receipt)
    return receipt
