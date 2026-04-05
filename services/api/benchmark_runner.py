import os
import json
import time
import math
import httpx

API_BASE = os.environ["BENCHMARK_API_BASE"].rstrip("/")
TOKEN = os.environ["BENCHMARK_AUTH_TOKEN"]
WORKFLOW = os.environ.get("BENCHMARK_WORKFLOW", "publish")
ITERATIONS = int(os.environ.get("BENCHMARK_ITERATIONS", "10"))
SUBMIT_TO_FHIR = os.environ.get("BENCHMARK_SUBMIT_TO_FHIR", "false").lower() == "true"
SCENARIO = os.environ.get("BENCHMARK_SCENARIO", "").strip().lower()

HEADERS = {
    "Authorization": f"Bearer {TOKEN}",
    "Content-Type": "application/json",
}

def summarize(samples_ms):
    samples = sorted(samples_ms)
    if not samples:
        return {
            "avg_ms": 0.0,
            "p95_ms": 0.0,
            "rps": 0.0,
            "total_wall_seconds": 0.0,
        }

    avg_ms = sum(samples) / len(samples)
    p95_index = max(0, math.ceil(0.95 * len(samples)) - 1)
    p95_ms = samples[p95_index]
    total_wall_seconds = sum(samples) / 1000.0
    rps = (len(samples) / total_wall_seconds) if total_wall_seconds > 0 else 0.0

    return {
        "avg_ms": round(avg_ms, 3),
        "p95_ms": round(p95_ms, 3),
        "rps": round(rps, 3),
        "total_wall_seconds": round(total_wall_seconds, 3),
    }

def timed_post(client, url, payload):
    t0 = time.perf_counter()
    resp = client.post(url, headers=HEADERS, json=payload)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return resp, dt_ms

def run_publish():
    samples = []
    success_count = 0
    error_count = 0
    flush_ms = None

    scenario = SCENARIO or "sync"
    endpoint = "/publish-event" if scenario == "sync" else "/publish-event-async"

    with httpx.Client(timeout=120.0) as client:
        for i in range(ITERATIONS):
            payload = {
                "patientPseudoId": f"bench-publish-{i:03d}",
                "patientGender": "female",
                "patientBirthDate": "1999-01-01",
                "organizationId": "ORG_BENCH",
                "purpose": "treatment",
                "observationCode": "29463-7",
                "observationSystem": "http://loinc.org",
                "observationDisplay": "Body Weight",
                "effectiveDateTime": "2026-03-23T10:00:00Z",
                "valueQuantity": {"value": 70 + (i % 5), "unit": "kg", "system": "http://unitsofmeasure.org", "code": "kg"},
                "submitToFhir": SUBMIT_TO_FHIR,
            }

            resp, dt_ms = timed_post(client, f"{API_BASE}{endpoint}", payload)
            samples.append(dt_ms)

            if resp.is_success:
                success_count += 1
            else:
                error_count += 1

        if scenario == "async":
            t0 = time.perf_counter()
            flush_resp = client.post(f"{API_BASE}/flush", headers=HEADERS)
            flush_ms = (time.perf_counter() - t0) * 1000.0
            if not flush_resp.is_success:
                error_count += 1

    result = {
        "workflow": "publish",
        "scenario": scenario,
        "iterations": ITERATIONS,
        "submitToFhir": SUBMIT_TO_FHIR,
        "success_count": success_count,
        "error_count": error_count,
    }
    result.update(summarize(samples))
    if flush_ms is not None:
        result["flush_ms"] = round(flush_ms, 3)
    return result

def run_consent():
    samples = []
    success_count = 0
    error_count = 0
    scenario = SCENARIO or "update_same_patient"

    with httpx.Client(timeout=120.0) as client:
        for i in range(ITERATIONS):
            patient_id = "bench-consent-001" if scenario == "update_same_patient" else f"bench-consent-{i:03d}"
            payload = {
                "patientPseudoId": patient_id,
                "allowedOrgs": ["ORG_A", "ORG_B"] if i % 2 == 0 else ["ORG_A", "ORG_C"],
                "resourceTypes": ["Observation", "DocumentReference"],
                "purpose": "treatment" if i % 2 == 0 else "research",
                "enabled": True,
            }

            resp, dt_ms = timed_post(client, f"{API_BASE}/consent", payload)
            samples.append(dt_ms)

            if resp.is_success:
                success_count += 1
            else:
                error_count += 1

    result = {
        "workflow": "consent",
        "scenario": scenario,
        "iterations": ITERATIONS,
        "success_count": success_count,
        "error_count": error_count,
    }
    result.update(summarize(samples))
    return result

def seed_access_policy(client):
    payload = {
        "patientPseudoId": "bench-access-001",
        "allowedOrgs": ["ORG_X"],
        "resourceTypes": ["Observation"],
        "purpose": "treatment",
        "enabled": True,
    }
    client.post(f"{API_BASE}/consent", headers=HEADERS, json=payload)

def run_access():
    samples = []
    success_count = 0
    error_count = 0
    granted_count = 0
    denied_count = 0
    scenario = SCENARIO or "granted"

    with httpx.Client(timeout=120.0) as client:
        seed_access_policy(client)

        for _ in range(ITERATIONS):
            if scenario == "denied":
                payload = {
                    "patientPseudoId": "bench-access-001",
                    "requestOrg": "ORG_Z",
                    "resourceType": "Observation",
                    "purpose": "treatment",
                }
            else:
                payload = {
                    "patientPseudoId": "bench-access-001",
                    "requestOrg": "ORG_X",
                    "resourceType": "Observation",
                    "purpose": "treatment",
                }

            resp, dt_ms = timed_post(client, f"{API_BASE}/access-request", payload)
            samples.append(dt_ms)

            if resp.is_success:
                success_count += 1
                try:
                    data = resp.json()
                    decision = data.get("decision") or data.get("result") or data.get("status")
                    if decision == "ACCESS_GRANTED":
                        granted_count += 1
                    elif decision == "ACCESS_DENIED":
                        denied_count += 1
                except Exception:
                    pass
            else:
                error_count += 1

    result = {
        "workflow": "access",
        "scenario": scenario,
        "iterations": ITERATIONS,
        "granted_count": granted_count,
        "denied_count": denied_count,
        "success_count": success_count,
        "error_count": error_count,
    }
    result.update(summarize(samples))
    return result

def main():
    if WORKFLOW == "publish":
        result = run_publish()
    elif WORKFLOW == "consent":
        result = run_consent()
    elif WORKFLOW == "access":
        result = run_access()
    else:
        result = {
            "error": f"unsupported workflow: {WORKFLOW}",
            "supported": ["publish", "consent", "access"],
        }

    print(json.dumps(result, ensure_ascii=False))

if __name__ == "__main__":
    main()
