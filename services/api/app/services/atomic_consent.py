"""Submit one consent mutation and return its own committed, bound receipt."""
from pathlib import Path
from functools import lru_cache
from typing import Any
import hashlib
import json
import re
import ssl
import uuid

from app.clients.fabric import fabric_client
from app.core.config import settings

SNAPSHOT_DOMAIN = b"EAL_CONSENT_POLICY_V1\n"


class ConsentConflictError(RuntimeError):
    def __init__(self, message: str, receipt_id: str):
        super().__init__(message)
        self.receipt_id = receipt_id


class ConsentOutcomeUnknown(RuntimeError):
    def __init__(self, message: str, receipt_id: str):
        super().__init__(message)
        self.receipt_id = receipt_id


@lru_cache(maxsize=1)
def _gateway_certificate_hash() -> str:
    certificates = sorted(p for p in (Path(settings.FABRIC_ADMIN_MSP) / "signcerts").iterdir() if p.is_file())
    if len(certificates) != 1:
        raise RuntimeError("Expected one public gateway signing certificate")
    der = ssl.PEM_cert_to_DER_cert(certificates[0].read_text())
    return hashlib.sha256(der).hexdigest()


def _decode_snapshot(receipt: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    snapshot_key = "previousPolicySnapshotJSON" if prefix else "policySnapshotJSON"
    hash_key = "previousPolicyHash" if prefix else "policyHash"
    snapshot = receipt.get(snapshot_key)
    if not isinstance(snapshot, str) or not snapshot:
        raise RuntimeError("Committed consent receipt has no policy snapshot")
    digest = hashlib.sha256(SNAPSHOT_DOMAIN + snapshot.encode("utf-8")).hexdigest()
    if digest != receipt.get(hash_key):
        raise RuntimeError("Committed consent receipt policy hash does not match its snapshot")
    try:
        policy = json.loads(snapshot)
    except (TypeError, ValueError) as error:
        raise RuntimeError("Invalid JSON in committed consent policy snapshot") from error
    if not isinstance(policy, dict):
        raise RuntimeError("Invalid committed policy snapshot")
    return policy


def _verify_receipt(receipt: Any, receipt_id: str, function: str,
                    intended: dict[str, Any] | None, previous: dict[str, Any] | None,
                    certificate_hash: str) -> dict[str, Any]:
    expected_version = previous["version"] if previous else 0
    patient = (intended or previous)["patientPseudoId"]
    event, decision = (("CONSENT_REVOKE", "REVOKED") if intended is None else
                       (("CONSENT_CREATE", "CREATED") if previous is None else ("CONSENT_UPDATE", "UPDATED")))
    if not isinstance(receipt, dict) or not (
        receipt.get("id") == receipt_id and receipt.get("patientPseudoId") == patient
        and receipt.get("docType") == "ConsentReceipt" and receipt.get("mutationMethod") == function
        and receipt.get("eventType") == event and receipt.get("decision") == decision
        and receipt.get("policyVersion") == str(expected_version + 1)
        and receipt.get("profileVersion") == settings.PROFILE_VERSION
        and receipt.get("issuerMSPID") == settings.FABRIC_MSP_ID
        and receipt.get("issuerCertificateSHA256") == certificate_hash and bool(receipt.get("issuerId"))
        and receipt.get("validationPassed") is True
        and re.fullmatch(r"[0-9a-f]{64}", str(receipt.get("txId", "")))
    ):
        raise RuntimeError("Committed receipt does not match the requested atomic consent mutation")
    policy = _decode_snapshot(receipt)
    if (policy.get("docType") != "consentPolicy" or policy.get("patientPseudoId") != patient
            or type(policy.get("version")) is not int or policy.get("version") != expected_version + 1
            or not isinstance(receipt.get("txTimestamp"), str) or not receipt["txTimestamp"]
            or policy.get("updatedAt") != receipt.get("txTimestamp")):
        raise RuntimeError("Committed consent policy identity/version does not match its receipt")
    expected = dict(intended or previous)
    if intended is None:
        expected["enabled"] = False
    for key in ["allowedOrgs", "resourceTypes", "purpose", "enabled"]:
        if policy.get(key) != expected.get(key):
            raise RuntimeError("Committed consent policy does not match the requested " + key)
    for key in ["validFrom", "validUntil"]:
        if (policy.get(key) or "") != (expected.get(key) or "") or (receipt.get(key) or "") != (policy.get(key) or ""):
            raise RuntimeError("Committed consent validity bounds differ from the request")
    if receipt.get("purpose") != policy["purpose"] or receipt.get("resourceType") != ",".join(policy["resourceTypes"]):
        raise RuntimeError("Committed receipt does not describe its policy")
    if previous:
        if _decode_snapshot(receipt, "previous") != previous:
            raise RuntimeError("Committed consent receipt does not match the observed previous policy")
    elif receipt.get("previousPolicyHash") or receipt.get("previousPolicySnapshotJSON"):
        raise RuntimeError("Consent creation unexpectedly refers to a previous policy")
    return {"policy": policy, "receipt": dict(receipt, receiptType="ConsentReceipt")}


def mutate_consent_and_receipt(intended: dict[str, Any] | None,
                               previous: dict[str, Any] | None) -> dict[str, Any]:
    """Compare-and-set the observed version. Never resubmit after an ambiguous outcome."""
    if intended is None and previous is None:
        raise ValueError("No policy to revoke")
    expected = previous["version"] if previous else 0
    if isinstance(expected, bool) or not isinstance(expected, int) or not 0 <= expected < 2147483647:
        raise RuntimeError("Invalid observed consent policy version")
    patient = (intended or previous)["patientPseudoId"]
    if previous and previous.get("patientPseudoId") != patient:
        raise RuntimeError("Observed consent belongs to another patient")
    certificate_hash = _gateway_certificate_hash()
    receipt_id = str(uuid.uuid4())
    if intended is None:
        function = "RevokeConsentAndCreateReceipt"
        args = [receipt_id, patient, str(expected), settings.PROFILE_VERSION]
    else:
        function = "UpsertConsentAndCreateReceipt"
        args = [receipt_id, patient, json.dumps(intended["allowedOrgs"], separators=(",", ":")),
                json.dumps(intended["resourceTypes"], separators=(",", ":")), intended["purpose"],
                "true" if intended["enabled"] else "false", intended.get("validFrom") or "",
                intended.get("validUntil") or "", str(expected), settings.PROFILE_VERSION]
    invoke_error = None
    try:
        output = fabric_client.invoke(function, args, wait_for_event=True)
    except Exception as error:
        message = str(error)
        if "consent version conflict:" in message or "MVCC_READ_CONFLICT" in message or "PHANTOM_READ_CONFLICT" in message:
            raise ConsentConflictError(message, receipt_id) from error
        invoke_error = error
        output = ""
    try:
        committed = fabric_client.wait_for_json_query(
            "ReadReceipt", [receipt_id], predicate=lambda value: isinstance(value, dict) and value.get("id") == receipt_id,
            description="atomic consent receipt id=" + receipt_id, timeout=45.0,
        )
    except Exception as error:
        detail = str(invoke_error) if invoke_error else "Committed receipt was not observed"
        raise ConsentOutcomeUnknown(detail + "; reconciliation: " + str(error), receipt_id) from error
    result = _verify_receipt(committed, receipt_id, function, intended, previous, certificate_hash)
    result["fabricResult"] = output or ("Committed consent receipt " + receipt_id + (" (reconciled)" if invoke_error else ""))
    return result
