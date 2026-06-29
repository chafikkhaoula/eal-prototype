import json
import math
import os
import time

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
    resp = client.post(url, headers=HEADERS, json=payload, timeout=None)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return resp, dt_ms


def timed_get(client, url):
    t0 = time.perf_counter()
    resp = client.get(url, headers=HEADERS)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return resp, dt_ms


def response_error_text(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        return json.dumps(data, ensure_ascii=False)
    except Exception:
        return resp.text


def normalize_access_decision(data: dict) -> str | None:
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
            if value in {"ACCESS_GRANTED", "GRANTED"}:
                return "ACCESS_GRANTED"
            if value in {"ACCESS_DENIED", "DENIED"}:
                return "ACCESS_DENIED"

    granted_value = data.get("granted")
    if isinstance(granted_value, bool):
        return "ACCESS_GRANTED" if granted_value else "ACCESS_DENIED"

    allowed_value = data.get("allowed")
    if isinstance(allowed_value, bool):
        return "ACCESS_GRANTED" if allowed_value else "ACCESS_DENIED"

    return None


def run_publish():
    samples = []
    success_count = 0
    error_count = 0
    flush_ms = None
    errors = []

    scenario = SCENARIO or "sync"
    endpoint = "/publish-event" if scenario == "sync" else "/publish-event-async"

    with httpx.Client(timeout=120.0) as client:
        for i in range(ITERATIONS):
            payload = {
                "patientPseudoId": f"bench-publish-{i:03d}",
                "patientGender": "female",
                "patientBirthDate": "1999-01-01",
                "organizationId": "org-A",
                "purpose": "treatment",
                "observationCode": "29463-7",
                "observationSystem": "http://loinc.org",
                "observationDisplay": "Body weight",
                "effectiveDateTime": "2026-03-23T10:00:00Z",
                "valueQuantity": {
                    "value": 70 + (i % 5),
                    "unit": "kg",
                    "system": "http://unitsofmeasure.org",
                    "code": "kg",
                },
                "submitToFhir": SUBMIT_TO_FHIR,
            }

            resp, dt_ms = timed_post(client, f"{API_BASE}{endpoint}", payload)
            samples.append(dt_ms)

            if resp.is_success:
                success_count += 1
            else:
                error_count += 1
                errors.append({
                    "iteration": i,
                    "status_code": resp.status_code,
                    "detail": response_error_text(resp),
                })

        if scenario == "async":
            t0 = time.perf_counter()
            flush_resp = client.post(f"{API_BASE}/flush", headers=HEADERS, timeout=None)
            flush_ms = (time.perf_counter() - t0) * 1000.0

            if not flush_resp.is_success:
                error_count += 1
                errors.append({
                    "iteration": "flush",
                    "status_code": flush_resp.status_code,
                    "detail": response_error_text(flush_resp),
                })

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

    if errors:
        result["errors"] = errors[:5]

    return result


def run_consent():
    samples = []
    success_count = 0
    error_count = 0
    errors = []
    scenario = SCENARIO or "update_same_patient"

    with httpx.Client(timeout=120.0) as client:
        for i in range(ITERATIONS):
            patient_id = "bench-consent-001" if scenario == "update_same_patient" else f"bench-consent-{i:03d}"
            payload = {
                "patientPseudoId": patient_id,
                "allowedOrgs": ["org-A", "org-B"] if i % 2 == 0 else ["org-A", "org-C"],
                "resourceTypes": ["Observation", "DocumentReference"],
                "purpose": "treatment" if i % 2 == 0 else "emergency",
                "enabled": True,
                "validFrom": "2026-04-06T00:00",
                "validUntil": "2026-12-31T23:59",
            }

            resp, dt_ms = timed_post(client, f"{API_BASE}/consent", payload)
            samples.append(dt_ms)

            if resp.is_success:
                success_count += 1
            else:
                error_count += 1
                errors.append({
                    "iteration": i,
                    "status_code": resp.status_code,
                    "detail": response_error_text(resp),
                })

    result = {
        "workflow": "consent",
        "scenario": scenario,
        "iterations": ITERATIONS,
        "success_count": success_count,
        "error_count": error_count,
    }
    result.update(summarize(samples))

    if errors:
        result["errors"] = errors[:5]

    return result


def seed_access_policy(client):
    payload = {
        "patientPseudoId": "bench-access-001",
        "allowedOrgs": ["org-A"],
        "resourceTypes": ["Observation"],
        "purpose": "treatment",
        "enabled": True,
        "validFrom": "2026-04-06T00:00",
        "validUntil": "2026-12-31T23:59",
    }
    client.post(f"{API_BASE}/consent", headers=HEADERS, json=payload)


def run_access():
    samples = []
    success_count = 0
    error_count = 0
    granted_count = 0
    denied_count = 0
    errors = []
    unmatched_responses = []
    scenario = SCENARIO or "granted"

    with httpx.Client(timeout=120.0) as client:
        seed_access_policy(client)

        for i in range(ITERATIONS):
            if scenario == "denied":
                payload = {
                    "patientPseudoId": "bench-access-001",
                    "requestOrg": "org-C",
                    "resourceType": "Observation",
                    "purpose": "treatment",
                }
            else:
                payload = {
                    "patientPseudoId": "bench-access-001",
                    "requestOrg": "org-A",
                    "resourceType": "Observation",
                    "purpose": "treatment",
                }

            resp, dt_ms = timed_post(client, f"{API_BASE}/access-request", payload)
            samples.append(dt_ms)

            if resp.is_success:
                success_count += 1
                try:
                    data = resp.json()
                    normalized = normalize_access_decision(data)

                    if normalized == "ACCESS_GRANTED":
                        granted_count += 1
                    elif normalized == "ACCESS_DENIED":
                        denied_count += 1
                    else:
                        unmatched_responses.append({
                            "iteration": i,
                            "response": data,
                        })
                except Exception:
                    unmatched_responses.append({
                        "iteration": i,
                        "response": resp.text,
                    })
            else:
                error_count += 1
                errors.append({
                    "iteration": i,
                    "status_code": resp.status_code,
                    "detail": response_error_text(resp),
                })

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

    if errors:
        result["errors"] = errors[:5]

    if unmatched_responses:
        result["unmatched_responses"] = unmatched_responses[:5]

    return result


def seed_audit_data(client):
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
        "effectiveDateTime": "2026-03-23T10:00:00Z",
        "valueQuantity": {
            "value": 68,
            "unit": "kg",
            "system": "http://unitsofmeasure.org",
            "code": "kg",
        },
        "submitToFhir": False,
    }
    client.post(f"{API_BASE}/publish-event", headers=HEADERS, json=publish_payload)

    consent_payload = {
        "patientPseudoId": patient_id,
        "allowedOrgs": ["org-A"],
        "resourceTypes": ["Observation", "DocumentReference"],
        "purpose": "treatment",
        "enabled": True,
        "validFrom": "2026-04-06T00:00",
        "validUntil": "2026-12-31T23:59",
    }
    client.post(f"{API_BASE}/consent", headers=HEADERS, json=consent_payload)

    access_payload = {
        "patientPseudoId": patient_id,
        "requestOrg": "org-A",
        "resourceType": "Observation",
        "purpose": "treatment",
    }
    client.post(f"{API_BASE}/access-request", headers=HEADERS, json=access_payload)

    return patient_id


def run_audit():
    samples = []
    success_count = 0
    error_count = 0
    timeline_samples = []
    cid_verify_samples = []
    errors = []
    scenario = SCENARIO or "timeline_only"

    with httpx.Client(timeout=120.0) as client:
        patient_id = seed_audit_data(client)

        for i in range(ITERATIONS):
            resp, dt_ms = timed_get(client, f"{API_BASE}/audit/{patient_id}")
            samples.append(dt_ms)
            timeline_samples.append(dt_ms)

            if not resp.is_success:
                error_count += 1
                errors.append({
                    "iteration": i,
                    "status_code": resp.status_code,
                    "detail": response_error_text(resp),
                })
                continue

            success_count += 1

            if scenario == "timeline_plus_verify":
                cid = None
                try:
                    data = resp.json()
                    for item in data.get("timeline", []):
                        c = item.get("cid")
                        if c and c != "[REDACTED]":
                            cid = c
                            break
                except Exception:
                    cid = None

                if cid:
                    verify_resp, verify_ms = timed_get(client, f"{API_BASE}/verify-cid/{cid}")
                    samples.append(verify_ms)
                    cid_verify_samples.append(verify_ms)

                    if verify_resp.is_success:
                        success_count += 1
                    else:
                        error_count += 1
                        errors.append({
                            "iteration": f"{i}-verify",
                            "status_code": verify_resp.status_code,
                            "detail": response_error_text(verify_resp),
                        })

    result = {
        "workflow": "audit",
        "scenario": scenario,
        "iterations": ITERATIONS,
        "success_count": success_count,
        "error_count": error_count,
    }
    result.update(summarize(samples))

    if timeline_samples:
        result["timeline_reconstruction_ms"] = round(sum(timeline_samples) / len(timeline_samples), 3)

    if cid_verify_samples:
        result["cid_verification_ms"] = round(sum(cid_verify_samples) / len(cid_verify_samples), 3)

    if errors:
        result["errors"] = errors[:5]

    return result


def main():
    if WORKFLOW == "publish":
        result = run_publish()
    elif WORKFLOW == "consent":
        result = run_consent()
    elif WORKFLOW == "access":
        result = run_access()
    elif WORKFLOW == "audit":
        result = run_audit()
    else:
        result = {
            "error": f"unsupported workflow: {WORKFLOW}",
            "supported": ["publish", "consent", "access", "audit"],
        }

    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
