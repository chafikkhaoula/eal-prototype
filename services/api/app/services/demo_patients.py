"""Allocate pre-enrolled synthetic patient IDs for the opt-in demo."""
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import re
import sqlite3

from app.core.config import settings

PATIENT_PATTERN = re.compile(r"eal-demo-patient-[0-9a-f]{32}")
ISSUER_ROLES = {"Admin", "Clinician"}


def is_demo_patient(patient: str) -> bool:
    return isinstance(patient, str) and PATIENT_PATTERN.fullmatch(patient) is not None


def scoped_patients(patients: list[str]) -> list[str]:
    """Use the enrolled scope, hiding synthetic IDs until actually allocated."""
    if not any(is_demo_patient(patient) for patient in patients):
        return patients
    if not settings.EAL_DEMO_PATIENTS_ENABLED:
        return [patient for patient in patients if not is_demo_patient(patient)]
    try:
        uri = Path(settings.EAL_DEMO_PATIENTS_DB).resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=3)) as db:
            allocated = {p for p, in db.execute("SELECT patient_id FROM demo_patient")}
    except sqlite3.Error:
        # Fail closed for synthetic cases, while retaining the normal patient scope.
        allocated = set()
    return [patient for patient in patients if not is_demo_patient(patient) or patient in allocated]


class DemoPoolEmpty(Exception):
    """The operator must provision additional synthetic IDs."""


class DemoRegistryMismatch(Exception):
    """The API and Fabric do not use the same pre-enrolled pool."""


def allocate(actor_id: str, request_id: str, eligible: set[str]) -> str:
    """Reserve exactly one eligible case per (actor, request), including on retry."""
    if not eligible:
        raise DemoPoolEmpty
    with closing(sqlite3.connect(settings.EAL_DEMO_PATIENTS_DB, timeout=8)) as db:
        db.execute("PRAGMA synchronous=FULL")
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS demo_patient ("
                "patient_id TEXT PRIMARY KEY NOT NULL, actor_id TEXT NOT NULL, "
                "request_id TEXT NOT NULL, allocated_at TEXT NOT NULL, "
                "UNIQUE(actor_id, request_id))"
            )
            retry = db.execute(
                "SELECT patient_id FROM demo_patient WHERE actor_id=? AND request_id=?",
                (actor_id, request_id),
            ).fetchone()
            if retry:
                if retry[0] not in eligible:
                    raise DemoRegistryMismatch
                return retry[0]
            occupied = {p for p, in db.execute("SELECT patient_id FROM demo_patient")}
            patient = min(eligible - occupied, default=None)
            if patient is None:
                raise DemoPoolEmpty
            db.execute(
                "INSERT INTO demo_patient VALUES (?, ?, ?, ?)",
                (patient, actor_id, request_id, datetime.now(timezone.utc).isoformat()),
            )
            return patient


def generate_demo_patient(user: dict, request_id: str) -> str:
    from app.clients.fabric import fabric_client
    from app.services.signed_requests import load_registry

    if not settings.EAL_DEMO_PATIENTS_ENABLED or user.get("role") not in ISSUER_ROLES:
        raise PermissionError
    actors, digest = load_registry()
    actor = actors.get(user["actorId"])
    if (not actor or not actor["enabled"] or actor["role"] != user["role"]
            or actor["organization"] != user["organization"]):
        raise PermissionError
    eligible = {patient for patient in actor["patients"] if is_demo_patient(patient)}
    if not eligible:
        raise DemoPoolEmpty
    if fabric_client.query("GetActorRegistryDigest", []) != digest:
        raise DemoRegistryMismatch
    return allocate(actor["actorId"], request_id, eligible)
