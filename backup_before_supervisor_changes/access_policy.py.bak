def evaluate_access(policy: dict | None, request_org: str, resource_type: str, purpose: str) -> tuple[str, str, str]:
    if not policy:
        return "DENIED", "ACCESS_DENIED", "no policy found"

    if not policy.get("enabled", False):
        return "DENIED", "ACCESS_DENIED", "policy disabled"

    if request_org not in policy.get("allowedOrgs", []):
        return "DENIED", "ACCESS_DENIED", "organization not allowed"

    if resource_type not in policy.get("resourceTypes", []):
        return "DENIED", "ACCESS_DENIED", "resource type not allowed"

    if purpose != policy.get("purpose"):
        return "DENIED", "ACCESS_DENIED", "purpose mismatch"

    return "GRANTED", "ACCESS_GRANTED", "policy matched"
