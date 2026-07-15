import asyncio
import json
import math
import os
import time

import httpx


API_BASE = os.environ["BENCHMARK_API_BASE"].rstrip("/")
TOKEN = os.environ["BENCHMARK_AUTH_TOKEN"]
WORKFLOW = os.environ.get(
    "BENCHMARK_WORKFLOW",
    "publish",
)
ITERATIONS = int(
    os.environ.get(
        "BENCHMARK_ITERATIONS",
        "10",
    )
)
CLIENTS = int(
    os.environ.get(
        "BENCHMARK_CLIENTS",
        "1",
    )
)
SUBMIT_TO_FHIR = (
    os.environ.get(
        "BENCHMARK_SUBMIT_TO_FHIR",
        "false",
    ).lower()
    == "true"
)
SCENARIO = os.environ.get(
    "BENCHMARK_SCENARIO",
    "",
).strip().lower()


HEADERS = {
    "Authorization": f"Bearer {TOKEN}",
    "Content-Type": "application/json",
}


def percentile(
    sorted_samples: list[float],
    fraction: float,
) -> float:
    if not sorted_samples:
        return 0.0

    index = max(
        0,
        math.ceil(
            fraction * len(sorted_samples)
        )
        - 1,
    )

    return sorted_samples[index]


def summarize(
    samples_ms: list[float],
    wall_seconds: float,
    success_count: int,
    error_count: int,
) -> dict:
    samples = sorted(samples_ms)

    completed_count = success_count + error_count

    completed_rps = (
        completed_count / wall_seconds
        if wall_seconds > 0
        else 0.0
    )

    successful_rps = (
        success_count / wall_seconds
        if wall_seconds > 0
        else 0.0
    )

    if not samples:
        return {
            "sample_count": 0,
            "completed_count": completed_count,
            "avg_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "rps": round(completed_rps, 3),
            "completed_rps": round(completed_rps, 3),
            "successful_rps": round(successful_rps, 3),
            "total_wall_seconds": round(
                wall_seconds,
                3,
            ),
        }

    avg_ms = sum(samples) / len(samples)

    return {
        "sample_count": len(samples),
        "completed_count": completed_count,
        "avg_ms": round(avg_ms, 3),
        "p50_ms": round(
            percentile(samples, 0.50),
            3,
        ),
        "p95_ms": round(
            percentile(samples, 0.95),
            3,
        ),
        "p99_ms": round(
            percentile(samples, 0.99),
            3,
        ),
        "rps": round(completed_rps, 3),
        "completed_rps": round(completed_rps, 3),
        "successful_rps": round(successful_rps, 3),
        "total_wall_seconds": round(
            wall_seconds,
            3,
        ),
    }


def response_error_text(
    resp: httpx.Response,
) -> str:
    try:
        data = resp.json()
        return json.dumps(
            data,
            ensure_ascii=False,
        )
    except Exception:
        return resp.text


def normalize_access_decision(
    data: dict,
) -> str | None:
    candidates = [
        data.get("decision"),
        data.get("accessDecision"),
        data.get("result"),
        data.get("status"),
        data.get("message"),
    ]

    for candidate in candidates:
        if isinstance(candidate, str):
            value = candidate.strip().upper()

            if value in {
                "ACCESS_GRANTED",
                "GRANTED",
            }:
                return "ACCESS_GRANTED"

            if value in {
                "ACCESS_DENIED",
                "DENIED",
            }:
                return "ACCESS_DENIED"

    granted_value = data.get("granted")

    if isinstance(granted_value, bool):
        return (
            "ACCESS_GRANTED"
            if granted_value
            else "ACCESS_DENIED"
        )

    allowed_value = data.get("allowed")

    if isinstance(allowed_value, bool):
        return (
            "ACCESS_GRANTED"
            if allowed_value
            else "ACCESS_DENIED"
        )

    return None


async def timed_post(
    client: httpx.AsyncClient,
    url: str,
    payload: dict,
) -> tuple[httpx.Response, float]:
    t0 = time.perf_counter()

    response = await client.post(
        url,
        headers=HEADERS,
        json=payload,
        timeout=None,
    )

    dt_ms = (
        time.perf_counter() - t0
    ) * 1000.0

    return response, dt_ms


async def timed_get(
    client: httpx.AsyncClient,
    url: str,
) -> tuple[httpx.Response, float]:
    t0 = time.perf_counter()

    response = await client.get(
        url,
        headers=HEADERS,
        timeout=None,
    )

    dt_ms = (
        time.perf_counter() - t0
    ) * 1000.0

    return response, dt_ms


async def run_limited(
    semaphore: asyncio.Semaphore,
    operation,
):
    async with semaphore:
        return await operation()


async def run_publish():
    samples = []
    success_count = 0
    error_count = 0
    errors = []
    flush_ms = None

    scenario = SCENARIO or "sync"

    endpoint = (
        "/publish-event"
        if scenario == "sync"
        else "/publish-event-async"
    )

    semaphore = asyncio.Semaphore(CLIENTS)

    async with httpx.AsyncClient(
        timeout=None,
    ) as client:

        async def execute(i: int):
            payload = {
                "patientPseudoId": (
                    f"bench-publish-{i:05d}"
                ),
                "patientGender": "female",
                "patientBirthDate": "1999-01-01",
                "organizationId": "org-A",
                "purpose": "treatment",
                "observationCode": "29463-7",
                "observationSystem": (
                    "http://loinc.org"
                ),
                "observationDisplay": (
                    "Body weight"
                ),
                "effectiveDateTime": (
                    "2026-03-23T10:00:00Z"
                ),
                "valueQuantity": {
                    "value": 70 + (i % 5),
                    "unit": "kg",
                    "system": (
                        "http://unitsofmeasure.org"
                    ),
                    "code": "kg",
                },
                "submitToFhir": SUBMIT_TO_FHIR,
            }

            return await run_limited(
                semaphore,
                lambda: timed_post(
                    client,
                    f"{API_BASE}{endpoint}",
                    payload,
                ),
            )

        wall_start = time.perf_counter()

        results = await asyncio.gather(
            *[
                execute(i)
                for i in range(ITERATIONS)
            ],
            return_exceptions=True,
        )

        wall_seconds = (
            time.perf_counter() - wall_start
        )

        for i, result in enumerate(results):
            if isinstance(result, Exception):
                error_count += 1
                errors.append(
                    {
                        "iteration": i,
                        "detail": repr(result),
                    }
                )
                continue

            response, dt_ms = result
            samples.append(dt_ms)

            if response.is_success:
                success_count += 1
            else:
                error_count += 1
                errors.append(
                    {
                        "iteration": i,
                        "status_code": (
                            response.status_code
                        ),
                        "detail": (
                            response_error_text(
                                response
                            )
                        ),
                    }
                )

        if scenario == "async":
            t0 = time.perf_counter()

            flush_response = await client.post(
                f"{API_BASE}/flush",
                headers=HEADERS,
                timeout=None,
            )

            flush_ms = (
                time.perf_counter() - t0
            ) * 1000.0

            if not flush_response.is_success:
                error_count += 1
                errors.append(
                    {
                        "iteration": "flush",
                        "status_code": (
                            flush_response.status_code
                        ),
                        "detail": (
                            response_error_text(
                                flush_response
                            )
                        ),
                    }
                )

    result = {
        "workflow": "publish",
        "scenario": scenario,
        "iterations": ITERATIONS,
        "clients": CLIENTS,
        "submitToFhir": SUBMIT_TO_FHIR,
        "success_count": success_count,
        "error_count": error_count,
    }

    result.update(
        summarize(
            samples,
            wall_seconds,
            success_count,
            error_count,
        )
    )

    if flush_ms is not None:
        result["flush_ms"] = round(
            flush_ms,
            3,
        )

    if errors:
        result["errors"] = errors[:5]

    return result


async def run_consent():
    samples = []
    success_count = 0
    error_count = 0
    errors = []

    scenario = (
        SCENARIO or "update_same_patient"
    )

    semaphore = asyncio.Semaphore(CLIENTS)

    async with httpx.AsyncClient(
        timeout=None,
    ) as client:

        def consent_payload(patient_id: str, i: int) -> dict:
            return {
                "patientPseudoId": patient_id,
                "allowedOrgs": (
                    ["org-A", "org-B"]
                    if i % 2 == 0
                    else ["org-A", "org-C"]
                ),
                "resourceTypes": [
                    "Observation",
                    "DocumentReference",
                ],
                "purpose": (
                    "treatment"
                    if i % 2 == 0
                    else "emergency"
                ),
                "enabled": True,
                "validFrom": "2026-04-06T00:00",
                "validUntil": "2026-12-31T23:59",
            }

        if scenario == "revoke_unique_patients":
            for i in range(ITERATIONS):
                patient_id = (
                    f"bench-consent-revoke-{i:05d}"
                )

                seed_response = await client.post(
                    f"{API_BASE}/consent",
                    headers=HEADERS,
                    json=consent_payload(patient_id, i),
                    timeout=None,
                )

                seed_response.raise_for_status()

        async def execute(i: int):
            if scenario == "revoke_unique_patients":
                patient_id = (
                    f"bench-consent-revoke-{i:05d}"
                )

                endpoint = f"{API_BASE}/consent/revoke"

                payload = {
                    "patientPseudoId": patient_id,
                }

            else:
                patient_id = (
                    "bench-consent-001"
                    if scenario == "update_same_patient"
                    else f"bench-consent-{i:05d}"
                )

                endpoint = f"{API_BASE}/consent"
                payload = consent_payload(patient_id, i)

            return await run_limited(
                semaphore,
                lambda: timed_post(
                    client,
                    endpoint,
                    payload,
                ),
            )

        wall_start = time.perf_counter()

        results = await asyncio.gather(
            *[
                execute(i)
                for i in range(ITERATIONS)
            ],
            return_exceptions=True,
        )

        wall_seconds = (
            time.perf_counter() - wall_start
        )

        for i, result in enumerate(results):
            if isinstance(result, Exception):
                error_count += 1
                errors.append(
                    {
                        "iteration": i,
                        "detail": repr(result),
                    }
                )
                continue

            response, dt_ms = result
            samples.append(dt_ms)

            if response.is_success:
                success_count += 1
            else:
                error_count += 1
                errors.append(
                    {
                        "iteration": i,
                        "status_code": (
                            response.status_code
                        ),
                        "detail": (
                            response_error_text(
                                response
                            )
                        ),
                    }
                )

    result = {
        "workflow": "consent",
        "scenario": scenario,
        "iterations": ITERATIONS,
        "clients": CLIENTS,
        "success_count": success_count,
        "error_count": error_count,
    }

    result.update(
        summarize(
            samples,
            wall_seconds,
            success_count,
            error_count,
        )
    )

    if errors:
        result["errors"] = errors[:5]

    return result


async def seed_access_policy(
    client: httpx.AsyncClient,
):
    payload = {
        "patientPseudoId": "bench-access-001",
        "allowedOrgs": ["org-A"],
        "resourceTypes": ["Observation"],
        "purpose": "treatment",
        "enabled": True,
        "validFrom": "2026-04-06T00:00",
        "validUntil": "2026-12-31T23:59",
    }

    response = await client.post(
        f"{API_BASE}/consent",
        headers=HEADERS,
        json=payload,
        timeout=None,
    )

    response.raise_for_status()


async def run_access():
    samples = []
    success_count = 0
    error_count = 0
    http_error_count = 0
    transport_error_count = 0
    granted_count = 0
    denied_count = 0
    errors = []
    transport_errors = []
    unmatched_responses = []

    scenario = SCENARIO or "granted"

    semaphore = asyncio.Semaphore(CLIENTS)

    async with httpx.AsyncClient(
        timeout=None,
    ) as client:

        await seed_access_policy(client)

        async def execute(i: int):
            if scenario == "denied":
                payload = {
                    "patientPseudoId": (
                        "bench-access-001"
                    ),
                    "requestOrg": "org-C",
                    "resourceType": "Observation",
                    "purpose": "treatment",
                }
            else:
                payload = {
                    "patientPseudoId": (
                        "bench-access-001"
                    ),
                    "requestOrg": "org-A",
                    "resourceType": "Observation",
                    "purpose": "treatment",
                }

            return await run_limited(
                semaphore,
                lambda: timed_post(
                    client,
                    f"{API_BASE}/access-request",
                    payload,
                ),
            )

        wall_start = time.perf_counter()

        results = await asyncio.gather(
            *[
                execute(i)
                for i in range(ITERATIONS)
            ],
            return_exceptions=True,
        )

        wall_seconds = (
            time.perf_counter() - wall_start
        )

        for i, result in enumerate(results):
            if isinstance(result, Exception):
                error_count += 1
                transport_error_count += 1

                transport_errors.append(
                    {
                        "iteration": i,
                        "exception_type": (
                            type(result).__name__
                        ),
                        "detail": str(result),
                        "representation": repr(result),
                    }
                )
                continue

            response, dt_ms = result
            samples.append(dt_ms)

            if response.is_success:
                success_count += 1

                try:
                    data = response.json()

                    normalized = (
                        normalize_access_decision(
                            data
                        )
                    )

                    if (
                        normalized
                        == "ACCESS_GRANTED"
                    ):
                        granted_count += 1

                    elif (
                        normalized
                        == "ACCESS_DENIED"
                    ):
                        denied_count += 1

                    else:
                        unmatched_responses.append(
                            {
                                "iteration": i,
                                "response": data,
                            }
                        )

                except Exception:
                    unmatched_responses.append(
                        {
                            "iteration": i,
                            "response": (
                                response.text
                            ),
                        }
                    )

            else:
                error_count += 1
                http_error_count += 1
                errors.append(
                    {
                        "iteration": i,
                        "status_code": (
                            response.status_code
                        ),
                        "detail": (
                            response_error_text(
                                response
                            )
                        ),
                    }
                )

    result = {
        "workflow": "access",
        "scenario": scenario,
        "iterations": ITERATIONS,
        "clients": CLIENTS,
        "attempted_count": ITERATIONS,
        "response_count": len(samples),
        "granted_count": granted_count,
        "denied_count": denied_count,
        "success_count": success_count,
        "error_count": error_count,
        "http_error_count": http_error_count,
        "transport_error_count": (
            transport_error_count
        ),
    }

    result.update(
        summarize(
            samples,
            wall_seconds,
            success_count,
            error_count,
        )
    )

    attempted_rps = (
        ITERATIONS / wall_seconds
        if wall_seconds > 0
        else 0.0
    )

    response_rps = (
        len(samples) / wall_seconds
        if wall_seconds > 0
        else 0.0
    )

    successful_rps = (
        success_count / wall_seconds
        if wall_seconds > 0
        else 0.0
    )

    result["completed_count"] = len(samples)
    result["rps"] = round(response_rps, 3)
    result["completed_rps"] = round(response_rps, 3)
    result["attempted_rps"] = round(attempted_rps, 3)
    result["response_rps"] = round(response_rps, 3)
    result["successful_rps"] = round(successful_rps, 3)

    if errors:
        result["http_errors"] = errors[:5]

    if transport_errors:
        result["transport_errors"] = (
            transport_errors[:5]
        )

    if unmatched_responses:
        result["unmatched_responses"] = (
            unmatched_responses[:5]
        )

    return result


async def seed_audit_data(
    client: httpx.AsyncClient,
):
    patient_id = "bench-audit-001"

    publish_payload = {
        "patientPseudoId": patient_id,
        "patientGender": "female",
        "patientBirthDate": "1999-01-01",
        "organizationId": "org-A",
        "purpose": "treatment",
        "observationCode": "29463-7",
        "observationSystem": "http://loinc.org",
        "observationDisplay": "Body weight",
        "effectiveDateTime": (
            "2026-03-23T10:00:00Z"
        ),
        "valueQuantity": {
            "value": 68,
            "unit": "kg",
            "system": (
                "http://unitsofmeasure.org"
            ),
            "code": "kg",
        },
        "submitToFhir": False,
    }

    await client.post(
        f"{API_BASE}/publish-event",
        headers=HEADERS,
        json=publish_payload,
        timeout=None,
    )

    consent_payload = {
        "patientPseudoId": patient_id,
        "allowedOrgs": ["org-A"],
        "resourceTypes": [
            "Observation",
            "DocumentReference",
        ],
        "purpose": "treatment",
        "enabled": True,
        "validFrom": "2026-04-06T00:00",
        "validUntil": "2026-12-31T23:59",
    }

    await client.post(
        f"{API_BASE}/consent",
        headers=HEADERS,
        json=consent_payload,
        timeout=None,
    )

    access_payload = {
        "patientPseudoId": patient_id,
        "requestOrg": "org-A",
        "resourceType": "Observation",
        "purpose": "treatment",
    }

    await client.post(
        f"{API_BASE}/access-request",
        headers=HEADERS,
        json=access_payload,
        timeout=None,
    )

    return patient_id


async def run_audit():
    samples = []
    success_count = 0
    error_count = 0
    errors = []

    scenario = SCENARIO or "timeline_only"

    semaphore = asyncio.Semaphore(CLIENTS)

    async with httpx.AsyncClient(
        timeout=None,
    ) as client:

        patient_id = await seed_audit_data(
            client
        )

        async def execute(i: int):
            return await run_limited(
                semaphore,
                lambda: timed_get(
                    client,
                    f"{API_BASE}/audit/{patient_id}",
                ),
            )

        wall_start = time.perf_counter()

        results = await asyncio.gather(
            *[
                execute(i)
                for i in range(ITERATIONS)
            ],
            return_exceptions=True,
        )

        wall_seconds = (
            time.perf_counter() - wall_start
        )

        for i, result in enumerate(results):
            if isinstance(result, Exception):
                error_count += 1
                errors.append(
                    {
                        "iteration": i,
                        "detail": repr(result),
                    }
                )
                continue

            response, dt_ms = result
            samples.append(dt_ms)

            if response.is_success:
                success_count += 1
            else:
                error_count += 1
                errors.append(
                    {
                        "iteration": i,
                        "status_code": (
                            response.status_code
                        ),
                        "detail": (
                            response_error_text(
                                response
                            )
                        ),
                    }
                )

    result = {
        "workflow": "audit",
        "scenario": scenario,
        "iterations": ITERATIONS,
        "clients": CLIENTS,
        "success_count": success_count,
        "error_count": error_count,
    }

    result.update(
        summarize(
            samples,
            wall_seconds,
            success_count,
            error_count,
        )
    )

    if errors:
        result["errors"] = errors[:5]

    return result


async def main():
    if WORKFLOW == "publish":
        result = await run_publish()

    elif WORKFLOW == "consent":
        result = await run_consent()

    elif WORKFLOW == "access":
        result = await run_access()

    elif WORKFLOW == "audit":
        result = await run_audit()

    else:
        result = {
            "error": (
                f"unsupported workflow: {WORKFLOW}"
            ),
            "supported": [
                "publish",
                "consent",
                "access",
                "audit",
            ],
        }

    print(
        json.dumps(
            result,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    asyncio.run(main())
