import json
import os
import subprocess
from typing import Any
from app.core.config import settings


ORG1_TLS_CERT = f"{settings.FABRIC_CRYPTO_BASE}/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
ORG2_TLS_CERT = f"{settings.FABRIC_CRYPTO_BASE}/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt"
ORG1_ADMIN_MSP = f"{settings.FABRIC_CRYPTO_BASE}/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp"
ORDERER_CA = f"{settings.FABRIC_CRYPTO_BASE}/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem"


def _peer_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"/fabric/bin:{env.get('PATH', '')}"
    env["FABRIC_CFG_PATH"] = settings.FABRIC_CFG_PATH
    env["CORE_PEER_TLS_ENABLED"] = "true" if settings.FABRIC_TLS_ENABLED else "false"
    env["CORE_PEER_LOCALMSPID"] = settings.FABRIC_MSP_ID
    env["CORE_PEER_TLS_ROOTCERT_FILE"] = ORG1_TLS_CERT
    env["CORE_PEER_MSPCONFIGPATH"] = ORG1_ADMIN_MSP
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
        "--cafile", ORDERER_CA,
        "-C", settings.FABRIC_CHANNEL,
        "-n", settings.FABRIC_CHAINCODE,
        "--peerAddresses", "peer0.org1.example.com:7051",
        "--tlsRootCertFiles", ORG1_TLS_CERT,
        "--peerAddresses", "peer0.org2.example.com:9051",
        "--tlsRootCertFiles", ORG2_TLS_CERT,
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
