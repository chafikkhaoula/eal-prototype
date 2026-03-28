import argparse
import json
import math
import os
import statistics
import sys
import time
import urllib.error
import urllib.request


API_BASE = os.getenv("BENCHMARK_API_BASE", "http://localhost:8000").rstrip("/")
AUTH_TOKEN = os.getenv("BENCHMARK_AUTH_TOKEN", "").strip()


def build_headers() -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
    }
    if AUTH_TOKEN:
        headers["Authorization"] = f"Bearer {AUTH_TOKEN}"
    return headers


def post_json(path: str, payload: dict, timeout: int = 120):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{API_BASE}{path}",
        data=body,
        headers=build_headers(),
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
            data = json.loads(raw) if raw else {}
            return response.status, data, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            data = {"raw": raw}
        return exc.code, data, raw


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    if len(values) == 1:
        return values[0]

    ordered = sorted(values)
    rank = (len(ordered) - 1) * p
    lower = math.floor(rank)
    upper = math.ceil(rank)

    if lower == upper:
        return ordered[lower]

    weight = rank - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def make_payload(index: int, submit_to_fhir: bool) -> dict:
    return {
        "patientPseudoId": f"bench-pat-{index:03d}",
        "patientGender": "female",
        "patientBirthDate": "1999-05-10",
        "organizationId": "org-A",
        "purpose": "treatment",
        "observationCode": "8867-4",
        "observationSystem": "http://loinc.org",
        "observationDisplay": "Heart rate",
        "effectiveDateTime": "2026-03-10T12:00:00Z",
        "valueQuantity": {
            "value": 70 + index,
            "unit": "beats/minute",
            "code": "/min",
        },
        "submitToFhir": submit_to_fhir,
    }


def run_sync(iterations: int, submit_to_fhir: bool) -> dict:
    latencies = []
    started = time.perf_counter()

    for i in range(iterations):
        payload = make_payload(i + 1, submit_to_fhir)
        t0 = time.perf_counter()
        status, data, raw = post_json("/publish-event", payload)
        t1 = time.perf_counter()

        if status >= 400:
            raise RuntimeError(
                f"Sync benchmark failed at iteration {i + 1}: status={status}, response={raw or data}"
            )

        latencies.append((t1 - t0) * 1000.0)

    total_wall = time.perf_counter() - started
    return {
        "mode": "sync",
        "requests": iterations,
        "avg_ms": round(statistics.mean(latencies), 2),
        "p95_ms": round(percentile(latencies, 0.95), 2),
        "rps": round(iterations / total_wall, 2) if total_wall > 0 else 0.0,
        "total_wall_seconds": round(total_wall, 3),
    }


def flush_queue() -> tuple[float, dict]:
    t0 = time.perf_counter()
    status, data, raw = post_json("/flush", {})
    t1 = time.perf_counter()

    if status >= 400:
        raise RuntimeError(f"Flush failed: status={status}, response={raw or data}")

    return (t1 - t0) * 1000.0, data


def run_async(iterations: int, submit_to_fhir: bool) -> dict:
    latencies = []
    started = time.perf_counter()

    for i in range(iterations):
        payload = make_payload(i + 1, submit_to_fhir)
        t0 = time.perf_counter()
        status, data, raw = post_json("/publish-event-async", payload)
        t1 = time.perf_counter()

        if status >= 400:
            raise RuntimeError(
                f"Async benchmark failed at iteration {i + 1}: status={status}, response={raw or data}"
            )

        latencies.append((t1 - t0) * 1000.0)

    flush_ms, flush_result = flush_queue()
    total_wall = time.perf_counter() - started

    return {
        "mode": "async",
        "requests": iterations,
        "avg_ms": round(statistics.mean(latencies), 2),
        "p95_ms": round(percentile(latencies, 0.95), 2),
        "rps": round(iterations / total_wall, 2) if total_wall > 0 else 0.0,
        "total_wall_seconds": round(total_wall, 3),
        "flush_ms": round(flush_ms, 2),
        "flush_result": flush_result,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--submit-to-fhir", action="store_true")
    args = parser.parse_args()

    if not AUTH_TOKEN:
        raise RuntimeError("BENCHMARK_AUTH_TOKEN is missing")

    result = {
        "iterations": args.iterations,
        "submitToFhir": args.submit_to_fhir,
        "sync": run_sync(args.iterations, args.submit_to_fhir),
        "async": run_async(args.iterations, args.submit_to_fhir),
    }

    sys.stdout.write(json.dumps(result))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
