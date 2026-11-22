"""Verify exact actor-signed intent and reconcile its own committed receipt."""
import base64
import hashlib
import json
from pathlib import Path
import re
from datetime import datetime, timezone
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pydantic import BaseModel, ConfigDict, Field
from app.core.config import settings

DOMAIN = b"EAL_SIGNED_REQUEST_V1\n"
class SignedEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: str = Field(min_length=1, max_length=16384)
    signature: str = Field(min_length=86, max_length=86)

def _pairs(pairs):
    result = {}
    for key,value in pairs:
        if key in result: raise ValueError("Duplicate JSON member")
        result[key] = value
    return result

def strict_loads(value):
    try:
        parsed = json.loads(value, object_pairs_hook=_pairs,
                            parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))
    except RecursionError as error:
        raise ValueError("JSON nesting limit exceeded") from error
    def visit(item, depth=0):
        if depth > 80: raise ValueError("JSON nesting limit exceeded")
        if isinstance(item, dict):
            for child in item.values(): visit(child, depth+1)
        elif isinstance(item, list):
            for child in item: visit(child, depth+1)
    visit(parsed)
    return parsed

def b64decode(value):
    raw = base64.b64decode(value + "=" * (-len(value)%4), altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != value: raise ValueError("Noncanonical base64url")
    return raw

def load_registry():
    raw = Path(settings.EAL_ACTOR_REGISTRY_PATH).read_bytes()
    value = strict_loads(raw.decode("utf-8"))
    if value.get("schema") != "EAL_ACTOR_REGISTRY_V1" or not isinstance(value.get("actors"), list):
        raise ValueError("Actor registry unavailable")
    actors = {a["actorId"]:a for a in value["actors"]}
    if len(actors) != len(value["actors"]): raise ValueError("Duplicate actor registry entry")
    return actors, hashlib.sha256(raw).hexdigest()

def receipt_id(actor, request):
    return "signed-" + hashlib.sha256((actor+"\0"+request).encode()).hexdigest()

def verify_envelope(envelope, user, operation):
    if len(envelope.body.encode()) > 16384: raise ValueError("Signed body too large")
    request = strict_loads(envelope.body)
    fields = {"schema","actorId","operation","requestId","issuedAt","expiresAt","patientPseudoId","profileVersion","parameters"}
    if not isinstance(request, dict) or set(request) != fields or request["schema"] != "EAL_SIGNED_REQUEST_V1":
        raise ValueError("Invalid signed schema")
    if any(not isinstance(request[k],str) or not request[k] for k in fields-{"parameters"}):
        raise ValueError("Nonempty string fields required")
    if not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}",request[k]) for k in ("actorId","requestId")):
        raise ValueError("Invalid actor/request identifier")
    required = {"ACCESS_EVALUATE":{"publishReceiptId","targetPart","purpose"},
                "CONSENT_UPSERT":{"allowedOrgs","resourceTypes","purpose","enabled","validFrom","validUntil","expectedVersion"},
                "CONSENT_REVOKE":{"expectedVersion"}}
    p = request["parameters"]
    if operation not in required or not isinstance(p,dict) or set(p) != required[operation] or any(v is None for v in p.values()):
        raise ValueError("Invalid operation parameters")
    if "expectedVersion" in p and (type(p["expectedVersion"]) is not int or not 0 <= p["expectedVersion"] < 2147483647):
        raise ValueError("Invalid expected policy version")
    if operation == "ACCESS_EVALUATE" and (any(not isinstance(p[k],str) or not p[k] for k in p) or p["targetPart"] not in {"file","bundle"}):
        raise ValueError("Invalid publication target")
    if operation == "CONSENT_UPSERT":
        if type(p["enabled"]) is not bool: raise ValueError("enabled must be boolean")
        for field in ("allowedOrgs","resourceTypes"):
            if not isinstance(p[field],list) or not p[field] or any(not isinstance(v,str) or not v.strip() for v in p[field]):
                raise ValueError("Nonempty policy scopes required")
        if any(not isinstance(p[k],str) for k in ("purpose","validFrom","validUntil")) or not p["purpose"].strip():
            raise ValueError("Invalid policy purpose/bounds")
        times = []
        for field in ("validFrom","validUntil"):
            at = datetime.fromisoformat(p[field].replace("Z","+00:00")) if p[field] else None
            if at and not at.tzinfo: raise ValueError("Policy bounds require timezone")
            times.append(at)
        if all(times) and times[1] < times[0]: raise ValueError("Reversed policy bounds")
    if request["actorId"] != user.get("actorId") or request["operation"] != operation:
        raise PermissionError("Signed actor/operation differs from session")
    actor = load_registry()[0].get(request["actorId"])
    allowed = {"Requester","Admin"} if operation == "ACCESS_EVALUATE" else {"ConsentManager","Admin"}
    if not actor or not actor.get("enabled") or actor["role"] != user["role"] or actor["role"] not in allowed:
        raise PermissionError("Actor enrollment/role unavailable")
    if request["patientPseudoId"] not in actor.get("patients",[]): raise PermissionError("Patient outside enrolled scope")
    public = serialization.load_der_public_key(b64decode(actor["publicKeySPKI"]))
    if not isinstance(public,ec.EllipticCurvePublicKey) or not isinstance(public.curve,ec.SECP256R1): raise ValueError("P-256 key required")
    raw = b64decode(envelope.signature)
    if len(raw) != 64: raise ValueError("Invalid signature encoding")
    signature = utils.encode_dss_signature(int.from_bytes(raw[:32]), int.from_bytes(raw[32:]))
    public.verify(signature, DOMAIN+envelope.body.encode(), ec.ECDSA(hashes.SHA256()))
    issued = datetime.fromisoformat(request["issuedAt"].replace("Z","+00:00"))
    expires = datetime.fromisoformat(request["expiresAt"].replace("Z","+00:00"))
    if not issued.tzinfo or not expires.tzinfo or not (0 < (expires-issued).total_seconds() <= 300 and issued <= datetime.now(timezone.utc) <= expires):
        raise ValueError("Request outside signed lifetime")
    if request["profileVersion"] != settings.PROFILE_VERSION: raise ValueError("Profile version mismatch")
    return request,actor,receipt_id(request["actorId"],request["requestId"])

def _snapshot(stored, previous=False):
    text = stored.get("previousPolicySnapshotJSON" if previous else "policySnapshotJSON")
    digest = stored.get("previousPolicyHash" if previous else "policyHash")
    if not isinstance(text,str) or hashlib.sha256(b"EAL_CONSENT_POLICY_V1\n"+text.encode()).hexdigest() != digest:
        raise ValueError("Policy snapshot hash mismatch")
    value = strict_loads(text)
    fields = {"docType","patientPseudoId","allowedOrgs","resourceTypes","purpose","enabled","validFrom","validUntil","version","updatedAt"}
    if not isinstance(value,dict) or set(value) != fields or value["docType"] != "consentPolicy" or type(value["version"]) is not int or value["version"] < 1:
        raise ValueError("Invalid policy snapshot")
    if type(value["enabled"]) is not bool or any(not isinstance(value[k],list) or any(not isinstance(v,str) for v in value[k]) for k in ("allowedOrgs","resourceTypes")):
        raise ValueError("Invalid policy predicate types")
    return value

def _bound_result(stored, request, actor):
    from app.services.atomic_consent import _gateway_certificate_hash
    from app.clients.fabric import read_receipt
    try:
        if not re.fullmatch(r"[0-9a-f]{64}",stored.get("txId","")) or stored.get("issuerMSPID") != settings.FABRIC_MSP_ID or stored.get("issuerCertificateSHA256") != _gateway_certificate_hash() or not stored.get("issuerId") or stored.get("validationPassed") is not True:
            return False
        if stored.get("bundleCID") or stored.get("fileCID"):
            return False
        at = datetime.fromisoformat(stored["txTimestamp"].replace("Z","+00:00"))
        issued = datetime.fromisoformat(request["issuedAt"].replace("Z","+00:00"));expires = datetime.fromisoformat(request["expiresAt"].replace("Z","+00:00"))
        if not at.tzinfo or not issued <= at <= expires: return False
        policy = _snapshot(stored);p = request["parameters"]
        if policy["patientPseudoId"] != request["patientPseudoId"] or stored.get("policyVersion") != str(policy["version"]) or any((stored.get(k) or "") != policy[k] for k in ("validFrom","validUntil")): return False
        if request["operation"] != "ACCESS_EVALUATE":
            previous = _snapshot(stored,True) if p["expectedVersion"] else None
            if previous and (previous["version"] != p["expectedVersion"] or previous["patientPseudoId"] != request["patientPseudoId"]): return False
            if not previous and (stored.get("previousPolicySnapshotJSON") or stored.get("previousPolicyHash")): return False
            if request["operation"] == "CONSENT_UPSERT":
                expected = {"docType":"consentPolicy", "patientPseudoId":request["patientPseudoId"],
                            **{k:p[k] for k in ("allowedOrgs","resourceTypes","purpose","enabled","validFrom","validUntil")},
                            "version":p["expectedVersion"]+1, "updatedAt":stored["txTimestamp"]}
                event,decision = ("CONSENT_UPDATE","UPDATED") if previous else ("CONSENT_CREATE","CREATED")
                method = "SignedConsentUpsertV2"
            else:
                if not previous or not previous["enabled"]: return False
                expected = {**previous,"enabled":False,"version":previous["version"]+1,"updatedAt":stored["txTimestamp"]}
                event,decision,method = "CONSENT_REVOKE","REVOKED","SignedConsentRevokeV2"
            return (policy == expected and stored.get("docType") == "ConsentReceipt" and stored.get("eventType") == event
                    and stored.get("decision") == decision and stored.get("mutationMethod") == method and not stored.get("evaluationMethod")
                    and not stored.get("requestOrg") and not stored.get("targetCID") and not stored.get("publishReceiptId")
                    and stored.get("resourceType") == ",".join(policy["resourceTypes"]) and stored.get("purpose") == policy["purpose"])
        published = read_receipt(p["publishReceiptId"])
        target = published.get("fileCID" if p["targetPart"] == "file" else "bundleCID")
        if (published.get("docType") != "PublishReceipt" or published.get("eventType") != "PUBLISH" or published.get("validationPassed") is not True
            or published.get("patientPseudoId") != request["patientPseudoId"] or not target or stored.get("targetCID") != target
            or stored.get("publishReceiptId") != published.get("id") or stored.get("resourceType") != published.get("resourceType")
            or stored.get("requestOrg") != actor["organization"] or stored.get("purpose") != p["purpose"]): return False
        decision,reason = "GRANTED","Allowed by policy"
        if not policy["enabled"]: decision,reason = "DENIED","Policy disabled"
        elif policy["validFrom"] and at < datetime.fromisoformat(policy["validFrom"].replace("Z","+00:00")): decision,reason = "DENIED","Policy not yet active"
        elif policy["validUntil"] and at > datetime.fromisoformat(policy["validUntil"].replace("Z","+00:00")): decision,reason = "DENIED","Policy expired"
        elif policy["allowedOrgs"] and actor["organization"] not in policy["allowedOrgs"]: decision,reason = "DENIED","Requesting organization not allowed"
        elif policy["resourceTypes"] and published["resourceType"] not in policy["resourceTypes"]: decision,reason = "DENIED","Resource type not allowed"
        elif policy["purpose"] and p["purpose"] != policy["purpose"]: decision,reason = "DENIED","Purpose not allowed"
        return (stored.get("docType") == "AccessReceipt" and stored.get("evaluationMethod") == "EvaluatePublishedAccessV2"
                and stored.get("decision") == decision and stored.get("reason") == reason
                and stored.get("eventType") == ("ACCESS_GRANTED" if decision == "GRANTED" else "ACCESS_DENIED")
                and not stored.get("mutationMethod") and not stored.get("previousPolicySnapshotJSON") and not stored.get("previousPolicyHash"))
    except (ValueError, TypeError, KeyError, RuntimeError, OSError):
        return False

def receipt_matches(stored, envelope, request, actor, expected_id):
    if not isinstance(stored,dict): return False
    expected = {"id":expected_id,"evidenceVersion":"EAL_EVIDENCE_V2","signedRequestJSON":envelope.body,
                "actorSignature":envelope.signature,"actorId":actor["actorId"],"actorOrg":actor["organization"],"actorRole":actor["role"],
                "actorKeySHA256":hashlib.sha256(b64decode(actor["publicKeySPKI"])).hexdigest(),"registrySHA256":load_registry()[1],
                "requestId":request["requestId"],"patientPseudoId":request["patientPseudoId"],"profileVersion":request["profileVersion"]}
    return all(stored.get(k) == v for k,v in expected.items()) and _bound_result(stored,request,actor)

class SignedServiceUnavailable(RuntimeError): pass
class SignedConsentRequired(RuntimeError): pass
class SignedOutcomeUnknown(RuntimeError):
    def __init__(self, receipt_id):
        self.receipt_id = receipt_id
        super().__init__("Commit outcome unresolved; check the existing receipt before another request")
class SignedConflict(RuntimeError):
    def __init__(self, message, receipt_id):
        self.receipt_id = receipt_id
        super().__init__(message)

def submit_signed(envelope, request, actor, expected_id):
    from app.clients.fabric import fabric_client, read_receipt
    try:
        stored = read_receipt(expected_id)
    except Exception as error:
        if "does not exist" not in str(error).lower() and "not found" not in str(error).lower():
            raise SignedServiceUnavailable("Pre-submission ledger query unavailable") from error
    else:
        if not receipt_matches(stored,envelope,request,actor,expected_id): raise ValueError("Request identifier bound to different evidence")
        return stored
    try:
        fabric_client.invoke("SubmitSignedRequest", [envelope.body,envelope.signature], wait_for_event=True)
    except Exception as error:
        message = str(error).lower()
        if (request["operation"] == "ACCESS_EVALUATE"
            and "endorsement failure" in message
            and f"consent policy for patient {request['patientPseudoId']} does not exist".lower() in message):
            raise SignedConsentRequired("A sharing rule must be saved for this patient first") from error
        if "mvcc_read_conflict" in message or "consent version conflict" in message:
            raise SignedConflict("Policy conflict: inspect the current version before signing a new request",expected_id) from error
        try:
            stored = read_receipt(expected_id)
            if receipt_matches(stored,envelope,request,actor,expected_id): return stored
        except Exception:
            pass
        raise SignedOutcomeUnknown(expected_id) from error
    try:
        return fabric_client.wait_for_json_query("ReadReceipt", [expected_id],
            predicate=lambda row:receipt_matches(row,envelope,request,actor,expected_id),description="signed receipt "+expected_id)
    except Exception as error:
        raise SignedOutcomeUnknown(expected_id) from error
