"""Operator-enrolled local authentication; no built-in accounts or signing secret."""
import base64
import hashlib
import hmac
import json
from pathlib import Path
import time
from app.core.config import settings

TOKEN_TTL_SECONDS = 3600
ROLE_TO_ALLOWED_PAGES = {"Clinician":["/publish"], "ConsentManager":["/consent"], "Requester":["/access"],
                         "Auditor":["/audit"], "Researcher":[], "Admin":["/publish","/consent","/access","/audit"]}
OPEN_EXACT_PATHS = {"/", "/auth/login"}
OPEN_PREFIXES = ("/health", "/docs", "/redoc", "/openapi.json")
API_ROLE_RULES = [
 ("/publish-event-async", {"Clinician","Admin"}), ("/publish-event", {"Clinician","Admin"}),
 ("/publish-document", {"Clinician","Admin"}), ("/ipfs/add-file", {"Admin"}),
 ("/consent", {"ConsentManager","Admin"}), ("/access-request", {"Requester","Admin"}),
 ("/access", {"Requester","Admin"}),
 ("/publications/", {"Requester","ConsentManager","Auditor","Admin"}),
 ("/demo-patients/generate", {"Clinician","Admin"}),
 ("/requests/", {"Requester","ConsentManager","Admin"}), ("/audit/", {"Auditor","Admin"}),
 ("/verify-receipt/", {"Auditor","Admin"}), ("/verify-cid/", {"Admin"}), ("/view-cid/", {"Admin"}),
 ("/benchmark/run", {"Admin"}), ("/flush", {"Researcher","Admin"}),
 ("/queue/", {"Clinician","Researcher","Admin"}), ("/auth/me", set(ROLE_TO_ALLOWED_PAGES)),
]

def _secret():
    value = settings.EAL_AUTH_SECRET.encode()
    if len(value) < 32:
        raise RuntimeError("Identity configuration requires a random EAL_AUTH_SECRET of at least 32 bytes")
    return value

def _encode(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")

def _decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

def _sign(body):
    return _encode(hmac.new(_secret(), body.encode(), hashlib.sha256).digest())

def _users():
    from app.services.signed_requests import strict_loads
    rows = strict_loads(Path(settings.EAL_AUTH_USERS_PATH).read_text())["users"]
    users = {row["username"]:row for row in rows}
    if len(users) != len(rows):
        raise RuntimeError("Duplicate configured usernames")
    return users

def _public_user(row):
    from app.services.signed_requests import load_registry
    actor = load_registry()[0].get(row.get("actorId"))
    if not row.get("enabled") or not actor or not actor.get("enabled") or row["role"] != actor["role"]:
        return None
    return {"username":row["username"], "actorId":actor["actorId"], "role":actor["role"],
            "organization":actor["organization"], "patients":actor["patients"], "publicKeySPKI":actor["publicKeySPKI"],
            "profileVersion":settings.PROFILE_VERSION, "allowedPages":ROLE_TO_ALLOWED_PAGES.get(actor["role"], []),
            "authVersion":hashlib.sha256(json.dumps(row,sort_keys=True).encode()).hexdigest()}

def authenticate_user(username, password):
    _secret()
    row = _users().get(username)
    if not row:
        hashlib.pbkdf2_hmac("sha256", password.encode(), b"EAL-unknown-user", 600000)
        return None
    try:
        algorithm, iterations, salt, expected = row["passwordHash"].split("$")
        if algorithm != "pbkdf2_sha256" or not 600000 <= int(iterations) <= 2000000:
            return None
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), _decode(salt), int(iterations))
        return _public_user(row) if hmac.compare_digest(actual, _decode(expected)) else None
    except (KeyError, ValueError, TypeError):
        return None

def create_access_token(user):
    body = _encode(json.dumps({"sub":user["username"], "authVersion":user["authVersion"], "iss":"EAL",
                               "exp":int(time.time())+TOKEN_TTL_SECONDS},separators=(",", ":")).encode())
    return body + "." + _sign(body)

def verify_access_token(token):
    try:
        body, signature = token.split(".",1)
        if not hmac.compare_digest(_sign(body), signature):
            return None
        payload = json.loads(_decode(body))
        if payload.get("iss") != "EAL" or type(payload.get("exp")) is not int or payload["exp"] <= time.time():
            return None
        row = _users().get(payload.get("sub"))
        user = _public_user(row) if row else None
        if not user or not hmac.compare_digest(user["authVersion"], str(payload.get("authVersion", ""))):
            return None
        return {**user, "sub":user["username"], "exp":payload["exp"]}
    except (ValueError, KeyError, TypeError, OSError, RuntimeError):
        return None

def is_open_path(path):
    return path in OPEN_EXACT_PATHS or any(path == prefix or path.startswith(prefix+"/") for prefix in OPEN_PREFIXES)

def get_allowed_roles_for_path(path):
    for rule, roles in API_ROLE_RULES:
        if path == rule or path.startswith(rule if rule.endswith("/") else rule+"/"):
            return roles
    return set()
