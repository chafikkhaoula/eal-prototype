from datetime import datetime, timezone


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def evaluate_access(policy: dict | None, request_org: str, resource_type: str, purpose: str) -> tuple[str, str, str]:
    if not policy:
        return "DENIED", "ACCESS_DENIED", "no policy found"

    if not policy.get("enabled", False):
        return "DENIED", "ACCESS_DENIED", "policy disabled"

    now = datetime.now(timezone.utc)
    valid_from = _parse_iso(policy.get("validFrom"))
    valid_until = _parse_iso(policy.get("validUntil"))

    if valid_from and now < valid_from:
        return "DENIED", "ACCESS_DENIED", "policy not active yet"

    if valid_until and now > valid_until:
        return "DENIED", "ACCESS_DENIED", "policy expired"

    if request_org not in policy.get("allowedOrgs", []):
        return "DENIED", "ACCESS_DENIED", "organization not allowed"

    if resource_type not in policy.get("resourceTypes", []):
        return "DENIED", "ACCESS_DENIED", "resource type not allowed"

    if purpose != policy.get("purpose"):
        return "DENIED", "ACCESS_DENIED", "purpose mismatch"

    return "GRANTED", "ACCESS_GRANTED", "policy matched"
