from datetime import datetime, timezone
from typing import Any


def _to_aware_utc(value: Any):
    if not value:
        return None

    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)

    return dt


def evaluate_access(
    policy: dict[str, Any],
    request_org: str,
    resource_type: str,
    purpose: str,
):
    now = datetime.now(timezone.utc)

    enabled = bool(policy.get("enabled", True))
    if not enabled:
        return "DENIED", "ACCESS_DENIED", "Policy disabled"

    valid_from = _to_aware_utc(policy.get("validFrom"))
    valid_until = _to_aware_utc(policy.get("validUntil"))

    if valid_from and now < valid_from:
        return "DENIED", "ACCESS_DENIED", "Policy not yet active"

    if valid_until and now > valid_until:
        return "DENIED", "ACCESS_DENIED", "Policy expired"

    allowed_orgs = policy.get("allowedOrgs") or []
    if allowed_orgs and request_org not in allowed_orgs:
        return "DENIED", "ACCESS_DENIED", "Requesting organization not allowed"

    resource_types = policy.get("resourceTypes") or []
    if resource_types and resource_type not in resource_types:
        return "DENIED", "ACCESS_DENIED", "Resource type not allowed"

    allowed_purpose = policy.get("purpose")
    if allowed_purpose and purpose != allowed_purpose:
        return "DENIED", "ACCESS_DENIED", "Purpose not allowed"

    return "GRANTED", "ACCESS_GRANTED", "Allowed by policy"
