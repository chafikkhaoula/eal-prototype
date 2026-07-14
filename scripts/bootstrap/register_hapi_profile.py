#!/usr/bin/env python3

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


HAPI_BASE_URL = os.getenv(
    "HAPI_BASE_URL",
    "http://localhost:8080/fhir",
).rstrip("/")

PROFILE_FILE = Path(
    os.getenv(
        "PROFILE_FILE",
        (
            "/app-root/docs/ig-lite/"
            "eal-transaction-bundle-profile.json"
        ),
    )
)

RESULTS_DIR = Path(
    os.getenv(
        "PROFILE_BOOTSTRAP_RESULTS_DIR",
        "/app/data/profile-bootstrap",
    )
)

MAX_ATTEMPTS = int(
    os.getenv(
        "PROFILE_BOOTSTRAP_MAX_ATTEMPTS",
        "60",
    )
)

RETRY_SECONDS = float(
    os.getenv(
        "PROFILE_BOOTSTRAP_RETRY_SECONDS",
        "2",
    )
)


def write_json(
    filename: str,
    value: dict,
) -> None:
    path = RESULTS_DIR / filename

    path.write_text(
        json.dumps(
            value,
            indent=2,
        )
        + "\n"
    )


def decode_body(
    body: bytes,
) -> dict:
    text = body.decode(
        "utf-8",
        errors="replace",
    )

    if not text:
        return {}

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {
            "raw": text,
        }


def request_json(
    method: str,
    url: str,
    payload: dict | None = None,
) -> tuple[int, dict]:
    data = None

    headers = {
        "Accept": "application/fhir+json",
    }

    if payload is not None:
        data = json.dumps(payload).encode(
            "utf-8"
        )

        headers[
            "Content-Type"
        ] = "application/fhir+json"

    request = urllib.request.Request(
        url,
        data=data,
        headers=headers,
        method=method,
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=30.0,
        ) as response:
            return (
                response.status,
                decode_body(response.read()),
            )

    except urllib.error.HTTPError as exc:
        return (
            exc.code,
            decode_body(exc.read()),
        )


def fail(
    message: str,
) -> None:
    print(message)
    raise SystemExit(1)


def load_profile() -> dict:
    if not PROFILE_FILE.is_file():
        fail(
            f"PROFILE_FILE_NOT_FOUND="
            f"{PROFILE_FILE}"
        )

    try:
        profile = json.loads(
            PROFILE_FILE.read_text()
        )
    except (
        OSError,
        json.JSONDecodeError,
    ) as exc:
        fail(
            f"PROFILE_FILE_INVALID={exc}"
        )

    required = {
        "resourceType": "StructureDefinition",
        "id": "eal-transaction-bundle",
        "url": (
            "https://eal.local/fhir/"
            "StructureDefinition/"
            "eal-transaction-bundle"
        ),
        "type": "Bundle",
        "derivation": "constraint",
    }

    errors = []

    for field, expected in required.items():
        actual = profile.get(field)

        if actual != expected:
            errors.append(
                {
                    "field": field,
                    "expected": expected,
                    "actual": actual,
                }
            )

    if errors:
        print(
            json.dumps(
                errors,
                indent=2,
            )
        )

        fail(
            "LOCAL_PROFILE_CHECK=FAILED"
        )

    print("LOCAL_PROFILE_CHECK=PASS")

    return profile


def wait_for_hapi() -> None:
    print(
        f"HAPI_BASE_URL={HAPI_BASE_URL}"
    )

    print("Waiting for HAPI FHIR...")

    metadata_url = (
        f"{HAPI_BASE_URL}/metadata"
    )

    for attempt in range(
        1,
        MAX_ATTEMPTS + 1,
    ):
        try:
            status, _ = request_json(
                "GET",
                metadata_url,
            )

            if 200 <= status < 300:
                print("HAPI_READY=true")
                return

        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
        ):
            pass

        print(
            f"HAPI_WAIT_ATTEMPT="
            f"{attempt}/{MAX_ATTEMPTS}"
        )

        time.sleep(
            RETRY_SECONDS
        )

    fail("HAPI_READY=false")


def validate_profile(
    profile: dict,
) -> None:
    status, outcome = request_json(
        "POST",
        (
            f"{HAPI_BASE_URL}/"
            "StructureDefinition/$validate"
        ),
        profile,
    )

    write_json(
        "profile-validation.json",
        outcome,
    )

    if not 200 <= status < 300:
        print(
            json.dumps(
                outcome,
                indent=2,
            )
        )

        fail(
            f"PROFILE_VALIDATION_HTTP="
            f"{status}"
        )

    issues = outcome.get(
        "issue",
        [],
    )

    warnings = [
        issue
        for issue in issues
        if issue.get("severity")
        == "warning"
    ]

    blocking = [
        issue
        for issue in issues
        if issue.get("severity")
        in {
            "error",
            "fatal",
        }
    ]

    print(
        "PROFILE_VALIDATION_WARNING_COUNT="
        f"{len(warnings)}"
    )

    print(
        "PROFILE_VALIDATION_BLOCKING_COUNT="
        f"{len(blocking)}"
    )

    if blocking:
        print(
            json.dumps(
                blocking,
                indent=2,
            )
        )

        fail(
            "PROFILE_VALIDATION_PASS=false"
        )

    print(
        "PROFILE_VALIDATION_PASS=true"
    )


def install_profile(
    profile: dict,
) -> None:
    profile_id = profile["id"]

    status, response = request_json(
        "PUT",
        (
            f"{HAPI_BASE_URL}/"
            f"StructureDefinition/{profile_id}"
        ),
        profile,
    )

    write_json(
        "profile-install.json",
        response,
    )

    print(
        f"PROFILE_INSTALL_HTTP={status}"
    )

    if status not in {
        200,
        201,
    }:
        print(
            json.dumps(
                response,
                indent=2,
            )
        )

        fail(
            "PROFILE_INSTALL_PASS=false"
        )


def verify_profile(
    profile: dict,
) -> None:
    canonical_url = profile["url"]
    profile_id = profile["id"]

    query = urllib.parse.urlencode(
        {
            "url": canonical_url,
        }
    )

    status, bundle = request_json(
        "GET",
        (
            f"{HAPI_BASE_URL}/"
            f"StructureDefinition?{query}"
        ),
    )

    write_json(
        "profile-search.json",
        bundle,
    )

    if not 200 <= status < 300:
        fail(
            f"PROFILE_SEARCH_HTTP={status}"
        )

    matches = []

    for entry in bundle.get(
        "entry",
        [],
    ):
        resource = entry.get(
            "resource",
            {},
        )

        if (
            resource.get("resourceType")
            == "StructureDefinition"
            and resource.get("id")
            == profile_id
            and resource.get("url")
            == canonical_url
        ):
            matches.append(resource)

    print(
        "PROFILE_SEARCH_TOTAL="
        f"{bundle.get('total', 0)}"
    )

    print(
        "PROFILE_EXACT_MATCH_COUNT="
        f"{len(matches)}"
    )

    if len(matches) != 1:
        fail(
            "PROFILE_REGISTRATION_"
            "NOT_VERIFIED"
        )

    installed = matches[0]

    print(
        "PROFILE_VERSION="
        f"{installed.get('version')}"
    )

    print(
        "PROFILE_STATUS="
        f"{installed.get('status')}"
    )

    print(
        "PROFILE_BOOTSTRAP_PASS=true"
    )


def main() -> None:
    RESULTS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    print(
        f"PROFILE_FILE={PROFILE_FILE}"
    )

    profile = load_profile()

    wait_for_hapi()
    validate_profile(profile)
    install_profile(profile)
    verify_profile(profile)


if __name__ == "__main__":
    try:
        main()
    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
    ) as exc:
        print(
            f"PROFILE_BOOTSTRAP_ERROR="
            f"{type(exc).__name__}: {exc}"
        )

        sys.exit(1)
