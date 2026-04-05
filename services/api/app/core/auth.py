import base64
import hashlib
import hmac
import json
import time
from typing import Any


AUTH_SECRET = "eal-local-auth-secret"
TOKEN_TTL_SECONDS = 12 * 60 * 60

ROLE_TO_ALLOWED_PAGES = {
    "Clinician": ["/publish"],
    "ConsentManager": ["/consent"],
    "Requester": ["/access"],
    "Auditor": ["/audit"],
    "Researcher": ["/benchmark"],
    "Admin": ["/publish", "/consent", "/access", "/audit", "/benchmark"],
}

USERS = {
    "clinician1": {
        "username": "clinician1",
        "password": "demo123",
        "role": "Clinician",
    },
    "consent1": {
        "username": "consent1",
        "password": "demo123",
        "role": "ConsentManager",
    },
    "requester1": {
        "username": "requester1",
        "password": "demo123",
        "role": "Requester",
    },
    "auditor1": {
        "username": "auditor1",
        "password": "demo123",
        "role": "Auditor",
    },
    "research1": {
        "username": "research1",
        "password": "demo123",
        "role": "Researcher",
    },
    "admin1": {
        "username": "admin1",
        "password": "demo123",
        "role": "Admin",
    },
}

OPEN_EXACT_PATHS = {
    "/",
    "/auth/login",
}

OPEN_PREFIXES = (
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
)

API_ROLE_RULES = [
    ("/publish-event-async", {"Clinician", "Researcher", "Admin"}),
    ("/publish-event", {"Clinician", "Researcher", "Admin"}),
    ("/publish-document", {"Clinician", "Admin"}),
    ("/ipfs/add-file", {"Clinician", "Admin"}),
    ("/consent", {"ConsentManager", "Researcher", "Admin"}),
    ("/access-request", {"Requester", "Researcher", "Admin"}),
    ("/audit/", {"Auditor", "Admin"}),
    ("/verify-cid/", {"Auditor", "Admin"}),
    ("/view-cid/", {"Auditor", "Admin"}),
    ("/benchmark/run", {"Researcher", "Admin"}),
    ("/flush", {"Researcher", "Admin"}),
    ("/auth/me", {"Clinician", "ConsentManager", "Requester", "Auditor", "Researcher", "Admin"}),
]


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _sign(data: str) -> str:
    digest = hmac.new(AUTH_SECRET.encode("utf-8"), data.encode("utf-8"), hashlib.sha256).digest()
    return _b64url_encode(digest)


def authenticate_user(username: str, password: str) -> dict[str, Any] | None:
    user = USERS.get(username)
    if not user:
        return None

    if user["password"] != password:
        return None

    role = user["role"]
    return {
        "username": user["username"],
        "role": role,
        "allowedPages": ROLE_TO_ALLOWED_PAGES.get(role, []),
    }


def create_access_token(user: dict[str, Any]) -> str:
    payload = {
        "sub": user["username"],
        "role": user["role"],
        "allowedPages": user["allowedPages"],
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }

    payload_part = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature_part = _sign(payload_part)
    return f"{payload_part}.{signature_part}"


def verify_access_token(token: str) -> dict[str, Any] | None:
    try:
        payload_part, signature_part = token.split(".", 1)
    except ValueError:
        return None

    expected_signature = _sign(payload_part)
    if not hmac.compare_digest(signature_part, expected_signature):
        return None

    try:
        payload = json.loads(_b64url_decode(payload_part).decode("utf-8"))
    except Exception:
        return None

    exp = payload.get("exp")
    if not isinstance(exp, int) or exp < int(time.time()):
        return None

    return payload


def is_open_path(path: str) -> bool:
    if path in OPEN_EXACT_PATHS:
        return True

    for prefix in OPEN_PREFIXES:
        if path.startswith(prefix):
            return True

    return False


def _path_matches(rule_path: str, current_path: str) -> bool:
    if current_path == rule_path:
        return True

    if rule_path.endswith("/") and current_path.startswith(rule_path):
        return True

    if current_path.startswith(f"{rule_path}/"):
        return True

    return False


def get_allowed_roles_for_path(path: str) -> set[str]:
    for rule_path, roles in API_ROLE_RULES:
        if _path_matches(rule_path, path):
            return roles
    return set()
