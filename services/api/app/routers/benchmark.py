import asyncio
import json
import os
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field

router = APIRouter()


class BenchmarkRunRequest(BaseModel):
    patientPseudoId: str = Field(min_length=1, max_length=128)
    workflow: Literal[
        "publish",
        "consent",
        "access",
        "audit",
    ] = "publish"

    iterations: int = Field(
        default=10,
        ge=1,
        le=5000,
    )

    clients: int = Field(
        default=1,
        ge=1,
        le=50,
    )

    submitToFhir: bool = False
    scenario: Optional[str] = None


def _runner_path() -> str:
    return str(
        Path(__file__).resolve().parents[1]
        / "benchmark_runner.py"
    )


@router.post("/benchmark/run")
async def run_benchmark(
    payload: BenchmarkRunRequest,
    request: Request,
    authorization: str = Header(default=""),
):
    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing bearer token",
        )

    token = authorization.removeprefix(
        "Bearer "
    ).strip()

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Invalid bearer token",
        )

    if payload.workflow in {"consent", "access"}:
        raise HTTPException(status_code=400, detail="Use scripts/security/signed_client.py; actor private keys never belong in the gateway benchmark process")
    if payload.patientPseudoId not in request.state.user.get("patients", []):
        raise HTTPException(status_code=403, detail="Patient outside enrolled scope")
    scenarios = (None, "sync", "async") if payload.workflow == "publish" else (None, "timeline_only")
    if payload.scenario not in scenarios:
        raise HTTPException(status_code=400, detail="Unsupported current diagnostic scenario")
    env = os.environ.copy()
    env["BENCHMARK_PATIENT"] = payload.patientPseudoId
    env["BENCHMARK_ORGANIZATION"] = request.state.user["organization"]

    env["BENCHMARK_API_BASE"] = (
        "http://localhost:8000"
    )
    env["BENCHMARK_AUTH_TOKEN"] = token
    env["BENCHMARK_WORKFLOW"] = payload.workflow
    env["BENCHMARK_ITERATIONS"] = str(
        payload.iterations
    )
    env["BENCHMARK_CLIENTS"] = str(
        payload.clients
    )
    env["BENCHMARK_SUBMIT_TO_FHIR"] = (
        "true"
        if payload.submitToFhir
        else "false"
    )
    env["BENCHMARK_SCENARIO"] = (
        payload.scenario or ""
    )

    process = await asyncio.create_subprocess_exec(
        "python3",
        _runner_path(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )

    stdout_bytes, stderr_bytes = (
        await process.communicate()
    )

    stdout = stdout_bytes.decode(
        "utf-8",
        errors="replace",
    ).strip()

    stderr = stderr_bytes.decode(
        "utf-8",
        errors="replace",
    ).strip()

    if process.returncode != 0:
        raise HTTPException(
            status_code=500,
            detail={
                "message": (
                    "Benchmark process failed"
                ),
                "stdout": stdout,
                "stderr": stderr,
            },
        )

    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        raise HTTPException(
            status_code=500,
            detail={
                "message": (
                    "Benchmark output "
                    "is not valid JSON"
                ),
                "stdout": stdout,
                "stderr": stderr,
            },
        )
