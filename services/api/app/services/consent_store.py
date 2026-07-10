from datetime import datetime, timezone
from typing import Any

from app.clients.fabric import (
    create_consent_policy,
    get_active_consent_policy,
    revoke_consent_policy,
    update_consent_policy,
)


def _now_utc_z() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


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
        "updatedAt": _now_utc_z(),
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

    if current_policy is None:
        create_consent_policy(policy_input)
    else:
        update_consent_policy(policy_input)

    stored_policy = get_consent_policy(
        policy_input["patientPseudoId"]
    )

    if stored_policy is None:
        raise RuntimeError(
            "Consent transaction completed, but the policy "
            "could not be read from Fabric world state"
        )

    return stored_policy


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

    revoke_consent_policy(
        patient_pseudo_id=patient_id,
        updated_at=_now_utc_z(),
    )

    revoked_policy = get_consent_policy(patient_id)

    if revoked_policy is None:
        raise RuntimeError(
            "Consent revocation completed, but the policy "
            "could not be read from Fabric world state"
        )

    return revoked_policy
