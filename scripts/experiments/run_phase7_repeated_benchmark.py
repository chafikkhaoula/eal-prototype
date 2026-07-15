#!/usr/bin/env python3

import argparse
import json
import os
import statistics
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any


DEFAULT_API_BASE = os.getenv(
    "EAL_API_BASE",
    "http://localhost:8000",
).rstrip("/")


def post_json(
    url: str,
    payload: dict[str, Any],
    token: str | None = None,
    timeout: int = 7200,
) -> tuple[int, dict[str, Any]]:
    headers = {
        "Content-Type": "application/json",
    }

    if token:
        headers["Authorization"] = f"Bearer {token}"

    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=timeout,
        ) as response:
            raw = response.read().decode("utf-8")
            data = json.loads(raw) if raw else {}
            return response.status, data

    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(
            "utf-8",
            errors="replace",
        )

        try:
            data = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            data = {"raw": raw}

        return exc.code, data


def login(
    api_base: str,
    username: str,
    password: str,
) -> str:
    status, data = post_json(
        f"{api_base}/auth/login",
        {
            "username": username,
            "password": password,
        },
        timeout=120,
    )

    if status != 200 or not data.get("token"):
        raise RuntimeError(
            f"Login failed: status={status}, response={data}"
        )

    return str(data["token"])


def sample_standard_deviation(
    values: list[float],
) -> float:
    if len(values) < 2:
        return 0.0

    return statistics.stdev(values)


def aggregate_metric(
    runs: list[dict[str, Any]],
    metric: str,
) -> dict[str, float] | None:
    values = [
        float(run[metric])
        for run in runs
        if isinstance(run.get(metric), (int, float))
    ]

    if not values:
        return None

    return {
        "mean": round(
            statistics.mean(values),
            3,
        ),
        "stddev": round(
            sample_standard_deviation(values),
            3,
        ),
        "min": round(min(values), 3),
        "max": round(max(values), 3),
    }


def main() -> None:
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--workflow",
        required=True,
        choices=[
            "publish",
            "consent",
            "access",
            "audit",
        ],
    )

    parser.add_argument(
        "--scenario",
        required=True,
    )

    parser.add_argument(
        "--iterations",
        type=int,
        required=True,
    )

    parser.add_argument(
        "--clients",
        type=int,
        required=True,
    )

    parser.add_argument(
        "--repeats",
        type=int,
        default=3,
    )

    parser.add_argument(
        "--submit-to-fhir",
        action="store_true",
    )

    parser.add_argument(
        "--api-base",
        default=DEFAULT_API_BASE,
    )

    parser.add_argument(
        "--username",
        default=os.getenv(
            "EAL_BENCHMARK_USERNAME",
            "admin1",
        ),
    )

    parser.add_argument(
        "--password",
        default=os.getenv(
            "EAL_BENCHMARK_PASSWORD",
            "demo123",
        ),
    )

    parser.add_argument(
        "--pause-seconds",
        type=float,
        default=1.0,
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=7200,
    )

    args = parser.parse_args()

    if args.iterations < 1:
        raise SystemExit(
            "iterations must be at least 1"
        )

    if args.clients < 1:
        raise SystemExit(
            "clients must be at least 1"
        )

    if args.repeats < 1:
        raise SystemExit(
            "repeats must be at least 1"
        )

    campaign_id = (
        time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        + "-"
        + uuid.uuid4().hex[:8]
    )

    scenario_name = (
        f"{args.workflow}_"
        f"{args.scenario}_"
        f"c{args.clients}_"
        f"n{args.iterations}_"
        f"{'fhir' if args.submit_to_fhir else 'no_fhir'}"
    )

    output_directory = (
        Path("results")
        / "phase7"
        / scenario_name
        / campaign_id
    )

    output_directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    token = login(
        args.api_base,
        args.username,
        args.password,
    )

    runs: list[dict[str, Any]] = []

    benchmark_payload = {
        "workflow": args.workflow,
        "scenario": args.scenario,
        "iterations": args.iterations,
        "clients": args.clients,
        "submitToFhir": args.submit_to_fhir,
    }

    for run_number in range(
        1,
        args.repeats + 1,
    ):
        print(
            f"RUN={run_number}/{args.repeats}",
            flush=True,
        )

        started = time.perf_counter()

        status, result = post_json(
            f"{args.api_base}/benchmark/run",
            benchmark_payload,
            token=token,
            timeout=args.timeout,
        )

        orchestrator_wall_seconds = (
            time.perf_counter() - started
        )

        if status != 200:
            error_path = (
                output_directory
                / f"run_{run_number:02d}_error.json"
            )

            error_path.write_text(
                json.dumps(
                    {
                        "httpStatus": status,
                        "response": result,
                    },
                    indent=2,
                )
                + "\n"
            )

            raise RuntimeError(
                f"Run {run_number} failed: "
                f"status={status}, response={result}"
            )

        result["run_number"] = run_number
        result["campaign_id"] = campaign_id
        result["orchestrator_wall_seconds"] = round(
            orchestrator_wall_seconds,
            3,
        )

        run_path = (
            output_directory
            / f"run_{run_number:02d}.json"
        )

        run_path.write_text(
            json.dumps(
                result,
                indent=2,
            )
            + "\n"
        )

        runs.append(result)

        print(
            "  "
            f"success={result.get('success_count')} "
            f"errors={result.get('error_count')} "
            f"avg_ms={result.get('avg_ms')} "
            f"p95_ms={result.get('p95_ms')} "
            f"rps={result.get('rps')}",
            flush=True,
        )

        if run_number < args.repeats:
            time.sleep(args.pause_seconds)

    total_attempts = (
        args.iterations
        * args.repeats
    )

    total_successes = sum(
        int(run.get("success_count", 0))
        for run in runs
    )

    total_errors = sum(
        int(run.get("error_count", 0))
        for run in runs
    )

    total_transport_errors = sum(
        int(run.get("transport_error_count", 0))
        for run in runs
    )

    total_http_errors = sum(
        int(run.get("http_error_count", 0))
        for run in runs
    )

    total_granted = sum(
        int(run.get("granted_count", 0))
        for run in runs
    )

    total_denied = sum(
        int(run.get("denied_count", 0))
        for run in runs
    )

    metric_names = [
        "avg_ms",
        "p50_ms",
        "p95_ms",
        "p99_ms",
        "rps",
        "completed_rps",
        "successful_rps",
        "total_wall_seconds",
        "flush_ms",
    ]

    aggregate_metrics = {}

    for metric_name in metric_names:
        metric_summary = aggregate_metric(
            runs,
            metric_name,
        )

        if metric_summary is not None:
            aggregate_metrics[
                metric_name
            ] = metric_summary

    completion_rate_pct = round(
        (
            total_successes
            / total_attempts
            * 100.0
        )
        if total_attempts
        else 0.0,
        3,
    )

    expected_decision_count = None
    decision_correctness_pct = None

    if args.workflow == "access":
        if args.scenario == "granted":
            expected_decision_count = total_granted
        elif args.scenario == "denied":
            expected_decision_count = total_denied

        if (
            expected_decision_count is not None
            and total_successes
        ):
            decision_correctness_pct = round(
                (
                    expected_decision_count
                    / total_successes
                    * 100.0
                ),
                3,
            )

    summary = {
        "phase": "Phase 7",
        "experiment": (
            "repeated_final_evaluation"
        ),
        "campaign_id": campaign_id,
        "configuration": benchmark_payload,
        "repeats": args.repeats,
        "total_attempts": total_attempts,
        "total_successes": total_successes,
        "total_errors": total_errors,
        "total_transport_errors": (
            total_transport_errors
        ),
        "total_http_errors": total_http_errors,
        "completion_rate_pct": (
            completion_rate_pct
        ),
        "success_rate_pct": (
            completion_rate_pct
        ),
        "granted_count": total_granted,
        "denied_count": total_denied,
        "decision_correctness_pct": (
            decision_correctness_pct
        ),
        "decision_accuracy_pct": (
            decision_correctness_pct
        ),
        "aggregate_metrics": aggregate_metrics,
        "run_files": [
            f"run_{index:02d}.json"
            for index in range(
                1,
                args.repeats + 1,
            )
        ],
        "verified": (
            total_successes == total_attempts
            and total_errors == 0
            and (
                decision_correctness_pct is None
                or decision_correctness_pct == 100.0
            )
        ),
    }

    summary_path = (
        output_directory
        / "summary.json"
    )

    summary_path.write_text(
        json.dumps(
            summary,
            indent=2,
        )
        + "\n"
    )

    latest_path = (
        Path("results")
        / "phase7"
        / f"{scenario_name}_latest_summary.json"
    )

    latest_path.write_text(
        json.dumps(
            summary,
            indent=2,
        )
        + "\n"
    )

    print()
    print(
        json.dumps(
            summary,
            indent=2,
        )
    )

    print()
    print(
        f"SUMMARY_PATH={summary_path}"
    )

    if not summary["verified"]:
        raise SystemExit(
            "PHASE7_REPEATED_BENCHMARK_FAILED"
        )


if __name__ == "__main__":
    main()
