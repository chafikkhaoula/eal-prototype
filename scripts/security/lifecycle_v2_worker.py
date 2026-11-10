#!/usr/bin/env python3
"""One bounded peer CLI operation inside the operator container; JSON in/out."""
import hashlib
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tarfile

PEERS = {f"peer{index}.org{org}.example.com": (port, org) for index, org, port in (
    (0, 1, 7051), (1, 1, 8051), (0, 2, 9051), (1, 2, 10051),
    (0, 3, 11051), (1, 3, 12051), (0, 4, 13051))}
READS = {"querycommitted", "queryinstalled", "queryapproved", "checkcommitreadiness"}
WRITES = {"install", "approveformyorg", "commit"}


def main():
    request = json.load(sys.stdin)
    operation = request["operation"]
    if operation == "backup-api-data":
        root = Path("/app/data")
        files = sorted(root.rglob("*"))
        if any(p.is_symlink() for p in files) or sum(p.stat().st_size for p in files if p.is_file()) > 256 * 1024**2:
            raise RuntimeError("API data backup requires review")
        output = Path("/tmp/eal-api-data-before-v2.tar.gz")
        with tarfile.open(output, "w:gz") as archive:
            archive.add(root, arcname="api-data", recursive=True)
        print(json.dumps({"path": str(output), "sha256": hashlib.sha256(output.read_bytes()).hexdigest()}))
        return
    peer = request["peer"]
    port, org = PEERS[peer]
    crypto = os.environ.get("FABRIC_CRYPTO_BASE", "/fabric/organizations")
    env = os.environ.copy()
    env.update({"PATH": "/fabric/bin:" + env.get("PATH", ""), "FABRIC_CFG_PATH": env.get("FABRIC_CFG_PATH", "/fabric/config"), "CORE_PEER_TLS_ENABLED": "true",
        "CORE_PEER_LOCALMSPID": f"Org{org}MSP", "CORE_PEER_ADDRESS": f"{peer}:{port}",
        "CORE_PEER_TLS_ROOTCERT_FILE": f"{crypto}/peerOrganizations/org{org}.example.com/peers/{peer}/tls/ca.crt",
        "CORE_PEER_MSPCONFIGPATH": (env.get("FABRIC_ADMIN_MSP") if org == 1 else None)
            or f"{crypto}/peerOrganizations/org{org}.example.com/users/Admin@org{org}.example.com/msp"})
    if operation == "identity":
        certs = [p for p in (Path(env["CORE_PEER_MSPCONFIGPATH"]) / "signcerts").iterdir() if p.is_file()]
        if len(certs) != 1 or not Path(env["CORE_PEER_TLS_ROOTCERT_FILE"]).is_file():
            raise RuntimeError("Incomplete administrator/TLS material")
        cert = ssl.PEM_cert_to_DER_cert(certs[0].read_text())
        print(json.dumps({"msp": env["CORE_PEER_LOCALMSPID"], "certificateSHA256": hashlib.sha256(cert).hexdigest(),
            "peerBinarySHA256": hashlib.sha256(Path("/fabric/bin/peer").read_bytes()).hexdigest()}))
        return
    if operation == "query":
        arguments = request["arguments"]
        if arguments[0] not in {"GetPatientTimeline", "RevokeConsentAndCreateReceipt"}:
            raise RuntimeError("Unsupported read-only proposal control")
        command = ["peer", "chaincode", "query", "-C", env.get("FABRIC_CHANNEL", "mychannel"),
            "-n", env.get("FABRIC_CHAINCODE", "receipts"), "-c", json.dumps({"Args": arguments})]
    elif operation in READS | WRITES:
        command = ["peer", "lifecycle", "chaincode", operation, *request.get("arguments", [])]
    else:
        raise RuntimeError("Unsupported lifecycle operation")
    result = subprocess.run(command, env=env, capture_output=True, text=True,
                            timeout=600 if operation == "install" else 150)
    print(json.dumps({"code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}))


if __name__ == "__main__":
    main()
