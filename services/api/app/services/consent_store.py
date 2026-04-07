import json
import os
from datetime import datetime, timezone
from app.core.config import settings


def _now_utc_z() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _ensure_store_dir() -> None:
    os.makedirs(os.path.dirname(settings.CONSENT_STORE_PATH), exist_ok=True)


def load_consent_store() -> dict:
    _ensure_store_dir()
    if not os.path.exists(settings.CONSENT_STORE_PATH):
        return {}
    with open(settings.CONSENT_STORE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def save_consent_store(data: dict) -> None:
    _ensure_store_dir()
    with open(settings.CONSENT_STORE_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def upsert_consent_policy(payload: dict) -> dict:
    data = load_consent_store()
    patient_id = payload["patientPseudoId"]

    previous = data.get(patient_id, {})
    next_version = int(previous.get("version", 0)) + 1

    record = {
        "patientPseudoId": patient_id,
        "allowedOrgs": payload["allowedOrgs"],
        "resourceTypes": payload["resourceTypes"],
        "purpose": payload["purpose"],
        "enabled": payload.get("enabled", True),
        "validFrom": payload.get("validFrom"),
        "validUntil": payload.get("validUntil"),
        "version": next_version,
        "updatedAt": _now_utc_z(),
    }

    data[patient_id] = record
    save_consent_store(data)
    return record


def get_consent_policy(patient_pseudo_id: str) -> dict | None:
    data = load_consent_store()
    return data.get(patient_pseudo_id)
