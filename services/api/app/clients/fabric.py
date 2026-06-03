import json
import os
import subprocess
from typing import Any
from app.core.config import settings


def _split_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _peer_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"/fabric/bin:{env.get('PATH', '')}"
    env["FABRIC_CFG_PATH"] = settings.FABRIC_CFG_PATH
    env["CORE_PEER_TLS_ENABLED"] = "true" if settings.FABRIC_TLS_ENABLED else "false"
    env["CORE_PEER_LOCALMSPID"] = settings.FABRIC_MSP_ID
    env["CORE_PEER_TLS_ROOTCERT_FILE"] = settings.FABRIC_PEER_TLS_ROOTCERT_FILE
    env["CORE_PEER_MSPCONFIGPATH"] = settings.FABRIC_ADMIN_MSP
    env["CORE_PEER_ADDRESS"] = settings.FABRIC_PEER_ADDRESS
    return env


def _run_peer_command(args: list[str], timeout: int = 120) -> str:
    result = subprocess.run(
        args,
        env=_peer_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "peer command failed")
    return result.stdout.strip()


def _invoke_peer_args() -> list[str]:
    peer_addresses = _split_csv(settings.FABRIC_ENDORSING_PEERS)
    tls_certs = _split_csv(settings.FABRIC_ENDORSING_TLS_CERTS)

    if len(peer_addresses) != len(tls_certs):
        raise RuntimeError("FABRIC_ENDORSING_PEERS and FABRIC_ENDORSING_TLS_CERTS must have the same number of entries")

    args: list[str] = []
    for address, cert in zip(peer_addresses, tls_certs):
        args.extend(["--peerAddresses", address, "--tlsRootCertFiles", cert])

    return args


def create_receipt(receipt: dict[str, Any]) -> str:
    ctor = json.dumps(
        {
            "function": "CreateReceipt",
            "Args": [
                receipt["id"],
                receipt["patientPseudoId"],
                receipt["eventType"],
                receipt.get("bundleCID", ""),
                receipt.get("fileCID", ""),
                receipt.get("decision", ""),
                receipt.get("requestOrg", ""),
                receipt.get("resourceType", ""),
                receipt.get("purpose", ""),
                receipt["policyVersion"],
                receipt["profileVersion"],
                "true" if receipt["validationPassed"] else "false",
                receipt["txTimestamp"],
            ],
        },
        separators=(",", ":"),
    )

    args = [
        "peer", "chaincode", "invoke",
        "-o", settings.FABRIC_ORDERER_ADDRESS,
        "--ordererTLSHostnameOverride", settings.FABRIC_ORDERER_TLS_HOSTNAME,
        "--tls",
        "--cafile", settings.FABRIC_ORDERER_CA,
        "-C", settings.FABRIC_CHANNEL,
        "-n", settings.FABRIC_CHAINCODE,
        *_invoke_peer_args(),
        "--waitForEvent",
        "--waitForEventTimeout", "30s",
        "-c", ctor,
    ]
    return _run_peer_command(args, timeout=180)


def get_patient_timeline(patient_pseudo_id: str) -> list[dict[str, Any]]:
    ctor = json.dumps(
        {"Args": ["GetPatientTimeline", patient_pseudo_id]},
        separators=(",", ":"),
    )

    args = [
        "peer", "chaincode", "query",
        "-C", settings.FABRIC_CHANNEL,
        "-n", settings.FABRIC_CHAINCODE,
        "-c", ctor,
    ]

    try:
        output = _run_peer_command(args)
    except RuntimeError as exc:
        message = str(exc)
        if "does not exist" in message.lower() or "not found" in message.lower():
            return []
        raise

    if output.startswith("Query Result:"):
        output = output.split("Query Result:", 1)[1].strip()

    if not output:
        return []

    return json.loads(output)
