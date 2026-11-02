from typing import Any

from app.clients.fabric import get_active_consent_policy
from app.services.atomic_consent import mutate_consent_and_receipt


def _normalize_policy_payload(payload: dict[str, Any]) -> dict[str, Any]:
    patient_id = str(payload["patientPseudoId"]).strip()
    purpose = str(payload["purpose"]).strip()

    allowed_orgs = [
        str(org).strip()
        for org in payload["allowedOrgs"]
        if str(org).strip()
    ]

    resource_types = [
        str(resource_type).strip()
        for resource_type in payload["resourceTypes"]
        if str(resource_type).strip()
    ]

    if not patient_id:
        raise ValueError("patientPseudoId is required")

    if not allowed_orgs:
        raise ValueError("allowedOrgs must not be empty")

    if not resource_types:
        raise ValueError("resourceTypes must not be empty")

    if not purpose:
        raise ValueError("purpose is required")

    return {
        "patientPseudoId": patient_id,
        "allowedOrgs": allowed_orgs,
        "resourceTypes": resource_types,
        "purpose": purpose,
        "enabled": bool(payload.get("enabled", True)),
        "validFrom": payload.get("validFrom"),
        "validUntil": payload.get("validUntil"),
    }


def get_consent_policy(
    patient_pseudo_id: str,
) -> dict[str, Any] | None:
    patient_id = str(patient_pseudo_id).strip()

    if not patient_id:
        raise ValueError("patientPseudoId is required")

    return get_active_consent_policy(patient_id)


def upsert_consent_policy(
    payload: dict[str, Any],
) -> dict[str, Any]:
    policy_input = _normalize_policy_payload(payload)

    current_policy = get_consent_policy(
        policy_input["patientPseudoId"]
    )

    return mutate_consent_and_receipt(policy_input, current_policy)


def revoke_consent(
    patient_pseudo_id: str,
) -> dict[str, Any]:
    patient_id = str(patient_pseudo_id).strip()

    if not patient_id:
        raise ValueError("patientPseudoId is required")

    current_policy = get_consent_policy(patient_id)

    if current_policy is None:
        raise ValueError(
            f"No consent policy found for patient {patient_id}"
        )

    if not current_policy.get("enabled", False):
        raise ValueError(
            f"Consent policy for patient {patient_id} is already revoked"
        )

    return mutate_consent_and_receipt(None, current_policy)
