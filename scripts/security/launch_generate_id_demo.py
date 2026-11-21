#!/usr/bin/env python3
"""Launch an independent EAL Generate ID demo from a reviewed patient pool."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import shlex
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener

SOURCE = "ebad0746bb212615f55d06737c073754a5091857"
CHANNEL = "ealgenerate"
CHAINCODE = "receipts"
CC = Path("services/fabric/chaincode/receipts-go")
ORDERER = "orderer.eal-demo.test"
PEER = "peer0.org1.eal-demo.test"
ORG = "org1.eal-demo.test"
ADMIN_MSP = f"peerOrganizations/{ORG}/users/Admin@{ORG}/msp"
PEER_NODE = f"peerOrganizations/{ORG}/peers/{PEER}"
ORDERER_NODE = f"ordererOrganizations/eal-demo.test/orderers/{ORDERER}"
UI_PORT = 3100
IPFS_PORT = 8181
DEMO_URL = f"http://127.0.0.1:{UI_PORT}"
UPSTREAM = {
    "peer": "peer0.org1.example.com", "orderer": "orderer.example.com",
    "ipfs": "eal-ipfs", "fhir": "eal-hapi-fhir", "fhir-db": "eal-hapi-postgres",
}
URL_OPENER = build_opener(ProxyHandler({}))


class DemoError(RuntimeError):
    pass


def need(check, message):
    if not check:
        raise DemoError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def json_text(obj):
    return json.dumps(obj, indent=2) + "\n"


def save(path, data):
    """Write stable preparation assets atomically, without overwriting a mismatch."""
    if isinstance(data, str):
        data = data.encode()
    if path.exists():
        need(path.read_bytes() == data, f"STAGED_FILE_CHANGED:{path.name}")
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    Path(file.name).replace(path)


def pool_digest(stage):
    raw = (stage / "pool/actors.json").read_bytes()
    policy = (
        "package main\n\n// Public synthetic demo enrollment.\n"
        "const trustedActorsJSON = " + json.dumps(raw.decode()) + "\n"
    )
    need((stage / "pool/actor_registry_policy.go").read_text() == policy, "POOL_GO_POLICY_MISMATCH")
    old = read_json(stage / "actors-current.json")
    new = json.loads(raw)
    need(old["schema"] == new["schema"] == "EAL_ACTOR_REGISTRY_V1", "POOL_SCHEMA_MISMATCH")
    a = {row["actorId"]: row for row in old["actors"]}
    b = {row["actorId"]: row for row in new["actors"]}
    need(len(a) == len(b) == len(old["actors"]) == len(new["actors"]) == 6 and a.keys() == b.keys(),
         "POOL_ACTORS_CHANGED")
    additions = None
    for actor, previous in a.items():
        updated = b[actor]
        fields = set(previous) | set(updated)
        need(all(previous.get(k) == updated.get(k) for k in fields - {"patients"}), "POOL_ACTORS_CHANGED")
        before, after = set(previous["patients"]), set(updated["patients"])
        need(before <= after, "POOL_PATIENT_REMOVED")
        diff = after - before
        need(diff and all(re.fullmatch(r"eal-demo-patient-[0-9a-f]{32}", p) for p in diff), "POOL_ID_INVALID")
        need(additions is None or additions == diff, "POOL_PATIENTS_DIFFER_BETWEEN_ACCOUNTS")
        additions = diff
    return sha(raw), len(additions)


def signature(rule):
    return {"Type": "Signature", "Rule": rule}


def implicit(rule):
    return {"Type": "ImplicitMeta", "Rule": rule}


def standard_policies():
    return {"Readers": implicit("ANY Readers"), "Writers": implicit("ANY Writers"),
            "Admins": implicit("MAJORITY Admins")}


def crypto_config():
    return {
        "OrdererOrgs": [{"Name": "Orderer", "Domain": "eal-demo.test", "EnableNodeOUs": True,
                         "Specs": [{"Hostname": "orderer"}]}],
        "PeerOrgs": [{"Name": "Org1", "Domain": ORG, "EnableNodeOUs": True,
                      "Template": {"Count": 1}, "Users": {"Count": 1}}],
    }


def channel_config(crypto):
    org1 = {
        "Name": "Org1MSP", "ID": "Org1MSP", "MSPDir": str(crypto / f"peerOrganizations/{ORG}/msp"),
        "Policies": {
            "Readers": signature("OR('Org1MSP.admin', 'Org1MSP.peer', 'Org1MSP.client')"),
            "Writers": signature("OR('Org1MSP.admin', 'Org1MSP.client')"),
            "Admins": signature("OR('Org1MSP.admin')"), "Endorsement": signature("OR('Org1MSP.peer')"),
        },
        "AnchorPeers": [{"Host": PEER, "Port": 7051}],
    }
    orderer = {
        "Name": "OrdererOrg", "ID": "OrdererMSP",
        "MSPDir": str(crypto / "ordererOrganizations/eal-demo.test/msp"),
        "OrdererEndpoints": [f"{ORDERER}:7050"],
        "Policies": {
            "Readers": signature("OR('OrdererMSP.member')"),
            "Writers": signature("OR('OrdererMSP.member')"),
            "Admins": signature("OR('OrdererMSP.admin')"),
        },
    }
    tls = str(crypto / ORDERER_NODE / "tls/server.crt")
    profile = {
        "Policies": standard_policies(),
        "Capabilities": {"V2_0": True},
        "Orderer": {
            "OrdererType": "etcdraft", "Addresses": [f"{ORDERER}:7050"], "Organizations": [orderer],
            "EtcdRaft": {"Consenters": [{"Host": ORDERER, "Port": 7050,
                                         "ClientTLSCert": tls, "ServerTLSCert": tls}]},
            "BatchTimeout": "2s",
            "BatchSize": {"MaxMessageCount": 10, "AbsoluteMaxBytes": "99 MB", "PreferredMaxBytes": "512 KB"},
            "Policies": {**standard_policies(), "BlockValidation": implicit("ANY Writers")},
            "Capabilities": {"V2_0": True},
        },
        "Application": {
            "Organizations": [org1],
            "Policies": {**standard_policies(), "LifecycleEndorsement": implicit("MAJORITY Endorsement"),
                         "Endorsement": implicit("MAJORITY Endorsement")},
            "Capabilities": {"V2_0": True},
        },
    }
    return {"Organizations": [orderer, org1], "Profiles": {"Demo": profile}}


def compose_config(runtime, source, tools, tags, project):
    crypto = runtime / "crypto"
    orderer_tls = f"/demo-crypto/{ORDERER_NODE}/tls"
    peer_tls = f"/demo-crypto/{PEER_NODE}/tls"
    orderer_env = {
        "ORDERER_GENERAL_LISTENADDRESS": "0.0.0.0", "ORDERER_GENERAL_LISTENPORT": "7050",
        "ORDERER_GENERAL_LOCALMSPID": "OrdererMSP", "ORDERER_GENERAL_LOCALMSPDIR": f"/demo-crypto/{ORDERER_NODE}/msp",
        "ORDERER_GENERAL_BOOTSTRAPMETHOD": "none", "ORDERER_CHANNELPARTICIPATION_ENABLED": "true",
        "ORDERER_GENERAL_TLS_ENABLED": "true", "ORDERER_GENERAL_TLS_PRIVATEKEY": f"{orderer_tls}/server.key",
        "ORDERER_GENERAL_TLS_CERTIFICATE": f"{orderer_tls}/server.crt",
        "ORDERER_GENERAL_TLS_ROOTCAS": f"[{orderer_tls}/ca.crt]",
        "ORDERER_GENERAL_CLUSTER_CLIENTCERTIFICATE": f"{orderer_tls}/server.crt",
        "ORDERER_GENERAL_CLUSTER_CLIENTPRIVATEKEY": f"{orderer_tls}/server.key",
        "ORDERER_GENERAL_CLUSTER_ROOTCAS": f"[{orderer_tls}/ca.crt]",
        "ORDERER_ADMIN_LISTENADDRESS": "0.0.0.0:7053", "ORDERER_ADMIN_TLS_ENABLED": "true",
        "ORDERER_ADMIN_TLS_PRIVATEKEY": f"{orderer_tls}/server.key",
        "ORDERER_ADMIN_TLS_CERTIFICATE": f"{orderer_tls}/server.crt",
        "ORDERER_ADMIN_TLS_ROOTCAS": f"[{orderer_tls}/ca.crt]",
        "ORDERER_ADMIN_TLS_CLIENTAUTHREQUIRED": "true",
        "ORDERER_ADMIN_TLS_CLIENTROOTCAS": f"[{orderer_tls}/ca.crt]",
        "ORDERER_FILELEDGER_LOCATION": "/var/hyperledger/production/orderer",
    }
    peer_env = {
        "CORE_PEER_ID": PEER, "CORE_PEER_ADDRESS": f"{PEER}:7051",
        "CORE_PEER_LISTENADDRESS": "0.0.0.0:7051",
        "CORE_PEER_CHAINCODEADDRESS": f"{PEER}:7052", "CORE_PEER_CHAINCODELISTENADDRESS": "0.0.0.0:7052",
        "CORE_PEER_LOCALMSPID": "Org1MSP", "CORE_PEER_MSPCONFIGPATH": f"/demo-crypto/{PEER_NODE}/msp",
        "CORE_PEER_GOSSIP_EXTERNALENDPOINT": f"{PEER}:7051",
        "CORE_PEER_GOSSIP_USELEADERELECTION": "false", "CORE_PEER_GOSSIP_ORGLEADER": "true",
        "CORE_PEER_TLS_ENABLED": "true", "CORE_PEER_TLS_CERT_FILE": f"{peer_tls}/server.crt",
        "CORE_PEER_TLS_KEY_FILE": f"{peer_tls}/server.key", "CORE_PEER_TLS_ROOTCERT_FILE": f"{peer_tls}/ca.crt",
        "CORE_VM_ENDPOINT": "unix:///host/var/run/docker.sock",
        "CORE_VM_DOCKER_HOSTCONFIG_NETWORKMODE": f"{project}_default",
        "CORE_LEDGER_STATE_STATEDATABASE": "goleveldb",
    }
    api_env = {
        "FABRIC_CHANNEL": CHANNEL, "FABRIC_CHAINCODE": CHAINCODE, "FABRIC_CFG_PATH": "/fabric/config",
        "FABRIC_MSP_ID": "Org1MSP", "FABRIC_TLS_ENABLED": "true",
        "FABRIC_PEER_ADDRESS": f"{PEER}:7051", "FABRIC_PEER_TLS_ROOTCERT_FILE": f"/fabric/organizations/{PEER_NODE}/tls/ca.crt",
        "FABRIC_ENDORSING_PEERS": f"{PEER}:7051",
        "FABRIC_ENDORSING_TLS_CERTS": f"/fabric/organizations/{PEER_NODE}/tls/ca.crt",
        "FABRIC_REQUIRED_ENDORSERS": "1", "FABRIC_ADMIN_MSP": f"/fabric/organizations/{ADMIN_MSP}",
        "FABRIC_ORDERER_ADDRESS": f"{ORDERER}:7050", "FABRIC_ORDERER_TLS_HOSTNAME": ORDERER,
        "FABRIC_ORDERER_CA": f"/fabric/organizations/{ORDERER_NODE}/tls/ca.crt",
        "EAL_DEMO_PATIENTS_ENABLED": "true", "EAL_DEMO_PATIENTS_DB": "/app/data/demo_patients.sqlite3",
        "HAPI_BASE_URL": "http://fhir:8080/fhir", "IPFS_API_URL": "http://ipfs:5001",
        "IPFS_GATEWAY_URL": f"http://127.0.0.1:{IPFS_PORT}",
        "PROFILE_FILE": "/app-root/docs/ig-lite/eal-transaction-bundle-profile.json",
        "PROFILE_BOOTSTRAP_RESULTS_DIR": "/app/data/profile-bootstrap",
        "PROFILE_BOOTSTRAP_MAX_ATTEMPTS": "150", "PROFILE_BOOTSTRAP_RETRY_SECONDS": "3",
    }
    # Mount the demo gateway's admin MSP and public TLS roots, not the node keys.
    api_crypto = [
        f"{crypto / ADMIN_MSP}:/fabric/organizations/{ADMIN_MSP}:ro",
        f"{crypto / PEER_NODE / 'tls/ca.crt'}:/fabric/organizations/{PEER_NODE}/tls/ca.crt:ro",
        f"{crypto / ORDERER_NODE / 'tls/ca.crt'}:/fabric/organizations/{ORDERER_NODE}/tls/ca.crt:ro",
    ]
    return {"services": {
        "orderer": {"image": tags["orderer"], "environment": orderer_env, "command": ["orderer"],
                    "networks": {"default": {"aliases": [ORDERER]}},
                    "volumes": [f"{crypto / ORDERER_NODE}:/demo-crypto/{ORDERER_NODE}:ro",
                                f"{tools / 'bin/osnadmin'}:/demo-bin/osnadmin:ro",
                                f"{runtime / 'artifacts'}:/demo-artifacts:ro",
                                "orderer-data:/var/hyperledger/production/orderer"]},
        "peer": {"image": tags["peer"], "environment": peer_env, "command": ["peer", "node", "start"],
                 "networks": {"default": {"aliases": [PEER]}},
                 "volumes": [f"{crypto / PEER_NODE}:/demo-crypto/{PEER_NODE}:ro",
                             f"{crypto / ADMIN_MSP}:/demo-crypto/{ADMIN_MSP}:ro",
                             f"{crypto / ORDERER_NODE / 'tls/ca.crt'}:/demo-crypto/{ORDERER_NODE}/tls/ca.crt:ro",
                             f"{runtime / 'artifacts'}:/demo-artifacts:ro",
                             "/var/run/docker.sock:/host/var/run/docker.sock",
                             "peer-data:/var/hyperledger/production"]},
        "fhir-db": {"image": tags["fhir-db"], "env_file": [str(runtime / "postgres.env")],
                    "volumes": ["fhir-data:/var/lib/postgresql/data"]},
        "fhir": {"image": tags["fhir"], "env_file": [str(runtime / "fhir.env")],
                 "environment": {"SPRING_DATASOURCE_URL": "jdbc:postgresql://fhir-db:5432/ealdemo",
                                 "SPRING_DATASOURCE_USERNAME": "ealdemo",
                                 "SPRING_DATASOURCE_DRIVER_CLASS_NAME": "org.postgresql.Driver",
                                 "SPRING_JPA_PROPERTIES_HIBERNATE_DIALECT": "ca.uhn.fhir.jpa.model.dialect.HapiFhirPostgresDialect",
                                 "HAPI_FHIR_ALLOW_EXTERNAL_REFERENCES": "true",
                                 "JAVA_TOOL_OPTIONS": "-Xms128m -Xmx640m"}},
        "ipfs": {"image": tags["ipfs"], "volumes": ["ipfs-data:/data/ipfs"],
                 "ports": [f"127.0.0.1:{IPFS_PORT}:8080"],
                 "command": ["daemon", "--offline", "--migrate=true"]},
        "api": {"image": tags["api"], "env_file": [str(runtime / "api.env")], "environment": api_env,
                "command": ["sh", "-ec", "export PATH=/fabric/bin:$$PATH; python /app-root/scripts/bootstrap/register_hapi_profile.py && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"],
                "volumes": [*api_crypto, f"{tools / 'bin'}:/fabric/bin:ro", f"{tools / 'config'}:/fabric/config:ro",
                            f"{runtime / 'identity'}:/app/data/identity:ro",
                            f"{source / 'scripts'}:/app-root/scripts:ro", f"{source / 'docs/ig-lite'}:/app-root/docs/ig-lite:ro",
                            "api-data:/app/data"]},
        "ui": {"image": tags["ui"], "ports": [f"127.0.0.1:{UI_PORT}:3000"]},
    }, "volumes": {name: {} for name in ["orderer-data", "peer-data", "api-data", "fhir-data", "ipfs-data"]}}


class Commands:
    def __init__(self, path):
        self.path = path
        path.mkdir(mode=0o700, exist_ok=True)

    def run(self, step, args, *, timeout=60, check=True, quiet=False, record=False, env=None, cwd=None):
        if not quiet:
            print(f"STEP={step}", flush=True)
        try:
            result = subprocess.run([str(a) for a in args], capture_output=True, text=True,
                                    encoding="utf-8", errors="replace",
                                    timeout=timeout, env=env, cwd=cwd)
        except subprocess.TimeoutExpired as error:
            if check:
                raise DemoError(f"TIMEOUT:{step}") from error
            result = subprocess.CompletedProcess(args, 124, "", "Probe timed out\n")
        if record or not quiet or result.returncode:
            (self.path / f"{step}.log").write_text(result.stdout + result.stderr)
        if check and result.returncode:
            raise DemoError(f"COMMAND_FAILED:{step}")
        return result


def wait_for(what, probe, timeout, interval=3):
    print(f"WAITING={what}", flush=True)
    started = time.monotonic()
    last_update = started
    while time.monotonic() - started < timeout:
        if probe():
            return
        now = time.monotonic()
        if now - last_update >= 25:
            print(f"WAITING={what}|{round(now - started)}s", flush=True)
            last_update = now
        time.sleep(interval)
    raise DemoError(f"NOT_READY:{what}")


def has_port(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def gateway_policy(pem):
    digest = sha(ssl.PEM_cert_to_DER_cert(pem))
    return (
        "package main\n\n// Isolated synthetic demo gateway certificate.\n"
        f'const gatewayMSPID = "Org1MSP"\nconst gatewayCertificateSHA256 = "{digest}"\n'
        "const gatewaySigningCertificatePEM = " + json.dumps(pem) + "\n"
    )


def prep_identity(stage, runtime, run):
    folder = runtime / "identity"
    folder.mkdir(mode=0o700, exist_ok=True)
    save(folder / "actors.json", (stage / "pool/actors.json").read_bytes())
    destination = folder / "users.json"
    if not destination.exists():
        with tempfile.TemporaryDirectory(dir=runtime) as scratch:
            path = Path(scratch) / "users.json"
            run.run("copy-demo-login-hashes", ["docker", "cp", "eal-api:/app/data/identity/users.json", path])
            actors = {row["actorId"]: row["role"] for row in read_json(folder / "actors.json")["actors"]}
            users = read_json(path)["users"]
            need({row["actorId"]: row["role"] for row in users} == actors and len(users) == len(actors),
                 "CURRENT_DEMO_LOGINS_DO_NOT_MATCH_POOL")
            need(all(row.get("enabled") is True and row.get("passwordHash") for row in users),
                 "DEMO_LOGINS_MISSING")
            save(destination, path.read_bytes())
    if not (runtime / "api.env").exists():
        save(runtime / "api.env", "EAL_AUTH_SECRET=" + secrets.token_urlsafe(48) + "\n")
    db_env = runtime / "postgres.env"
    if not db_env.exists():
        save(db_env, "POSTGRES_DB=ealdemo\nPOSTGRES_USER=ealdemo\nPOSTGRES_PASSWORD=" + secrets.token_urlsafe(32) + "\n")
    password = re.search(r"^POSTGRES_PASSWORD=([A-Za-z0-9_-]+)$", db_env.read_text(), re.M)
    need(password is not None, "DEMO_DATABASE_SECRET_FILE_INVALID")
    save(runtime / "fhir.env", f"SPRING_DATASOURCE_PASSWORD={password[1]}\n")


def build_package(stage, source, runtime, tools, digest, run):
    crypto = runtime / "crypto"
    if not crypto.is_dir():
        save(runtime / "cryptogen.yaml", json_text(crypto_config()))
        with tempfile.TemporaryDirectory(dir=runtime) as pending:
            target = Path(pending) / "generated"
            run.run("generate-isolated-fabric-crypto", [tools / "bin/cryptogen", "generate",
                    f"--config={runtime / 'cryptogen.yaml'}", f"--output={target}"])
            target.rename(crypto)
    signer_files = list((crypto / ADMIN_MSP / "signcerts").glob("*.pem"))
    need(len(signer_files) == 1, "EXPECTED_ONE_DEMO_GATEWAY_CERTIFICATE")
    configtx = runtime / "configtx"
    configtx.mkdir(mode=0o700, exist_ok=True)
    save(configtx / "configtx.yaml", json_text(channel_config(crypto)))
    artifacts = runtime / "artifacts"
    artifacts.mkdir(mode=0o700, exist_ok=True)
    genesis = artifacts / "demo.block"
    if not genesis.exists():
        run.run("build-isolated-channel-block", [tools / "bin/configtxgen", "-configPath", configtx,
                "-profile", "Demo", "-channelID", CHANNEL, "-outputBlock", artifacts / "demo.block.pending"])
        (artifacts / "demo.block.pending").replace(genesis)
    package = artifacts / "receipts.tar.gz"
    label = "eal_demo_" + digest[:12]
    if not package.exists():
        with tempfile.TemporaryDirectory(dir=runtime) as scratch:
            cc = Path(scratch) / "receipts"
            shutil.copytree(source / CC, cc)
            (cc / "actor_registry_policy.go").write_bytes((stage / "pool/actor_registry_policy.go").read_bytes())
            (cc / "gateway_identity_policy.go").write_text(gateway_policy(signer_files[0].read_text()))
            env = {**os.environ, "FABRIC_CFG_PATH": str(tools / "config"), "GOPROXY": "off", "GOSUMDB": "off",
                   "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=vendor", "GOWORK": "off", "GOMAXPROCS": "2"}
            run.run("test-demo-chaincode", ["go", "test", "-mod=vendor", "-p", "2", "./..."],
                    cwd=cc, env=env, timeout=720)
            run.run("package-demo-chaincode", [tools / "bin/peer", "lifecycle", "chaincode", "package",
                    artifacts / "receipts.pending", "--path", cc, "--lang", "golang", "--label", label],
                    env=env, timeout=180)
            (artifacts / "receipts.pending").replace(package)
    env = {**os.environ, "FABRIC_CFG_PATH": str(tools / "config")}
    package_id = run.run("calculate-demo-package-id", [
        tools / "bin/peer", "lifecycle", "chaincode", "calculatepackageid", package], env=env).stdout.strip()
    need(package_id == f"{label}:{sha(package.read_bytes())}", "DEMO_PACKAGE_ID_MISMATCH")
    return package_id


def prepare_images(source, project, run):
    tags = {}
    for service, running in UPSTREAM.items():
        image_id = run.run("read-cached-image-" + service,
                           ["docker", "inspect", "--format", "{{.Image}}", running]).stdout.strip()
        need(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id), "INVALID_CACHED_IMAGE_ID")
        tag = f"eal-local-demo/{service}:{project}"
        existing = run.run("check-demo-base-" + service, [
            "docker", "image", "inspect", "--format", "{{.Id}}", tag
        ], check=False, quiet=True)
        if existing.returncode:
            run.run("label-cached-image-" + service, ["docker", "image", "tag", image_id, tag])
        else:
            need(existing.stdout.strip() == image_id, f"DEMO_BASE_IMAGE_CHANGED:{service}")
        tags[service] = tag
    for service in ("api", "ui"):
        tag = f"eal-local-demo/{service}:{project}"
        result = run.run("check-built-" + service, [
            "docker", "image", "inspect", "--format", '{{index .Config.Labels "org.opencontainers.image.revision"}}',
            tag], check=False, quiet=True)
        if result.returncode:
            run.run("build-demo-" + service, ["docker", "build", "--tag", tag,
                    "--label", "org.opencontainers.image.revision=" + SOURCE, source / "services" / service], timeout=1800)
        else:
            need(result.stdout.strip() == SOURCE, f"UNEXPECTED_DEMO_IMAGE:{service}")
        tags[service] = tag
    return tags


def orderer_channel_names(result):
    if result.returncode:
        return None
    output = result.stdout.strip()
    if output.startswith("Status:"):
        status, _, output = output.partition("\n")
        if status.strip() != "Status: 200":
            return None
    try:
        body = json.loads(output)
    except ValueError:
        return None
    if not isinstance(body, dict) or "channels" not in body:
        return None
    channels = body["channels"]
    # Fabric marshals a nil channel slice as null before the first join.
    if channels is None:
        return set()
    if not isinstance(channels, list) or any(
        not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not entry["name"]
        for entry in channels
    ):
        return None
    return {entry["name"] for entry in channels}


def activate_fabric(compose, run, package_id):
    orderer_tls = f"/demo-crypto/{ORDERER_NODE}/tls"
    peer_tls = f"/demo-crypto/{PEER_NODE}/tls/ca.crt"
    orderer_ca = f"/demo-crypto/{ORDERER_NODE}/tls/ca.crt"
    admin = [*compose, "exec", "-T", "orderer", "/demo-bin/osnadmin", "channel"]
    admin_options = ["-o", f"{ORDERER}:7053", "--ca-file", f"{orderer_tls}/ca.crt",
                     "--client-cert", f"{orderer_tls}/server.crt", "--client-key", f"{orderer_tls}/server.key"]
    cli = [*compose, "exec", "-T", "-e", f"CORE_PEER_MSPCONFIGPATH=/demo-crypto/{ADMIN_MSP}", "peer", "peer"]
    lc = [*cli, "lifecycle", "chaincode"]
    orderer = ["-o", f"{ORDERER}:7050", "--tls", "--cafile", orderer_ca]
    definition = ["-C", CHANNEL, "-n", CHAINCODE, "-v", "1.0-demo", "--sequence", "1"]
    peers = ["--peerAddresses", f"{PEER}:7051", "--tlsRootCertFiles", peer_tls]

    def no_fail(step, args):
        return run.run(step, args, check=False, quiet=True, timeout=10)

    def list_channels():
        return orderer_channel_names(run.run(
            "orderer-channel-list", [*admin, "list", *admin_options],
            check=False, quiet=True, record=True, timeout=10,
        ))

    before_join = None
    def orderer_ready():
        nonlocal before_join
        before_join = list_channels()
        return before_join is not None

    try:
        wait_for("demo-orderer", orderer_ready, timeout=100)
        if CHANNEL not in before_join:
            run.run("join-demo-orderer", [*admin, "join", "--channelID", CHANNEL,
                    "--config-block", "/demo-artifacts/demo.block", *admin_options], timeout=40)
        wait_for("demo-orderer-channel", lambda: CHANNEL in (list_channels() or set()), timeout=80)
    except DemoError:
        run.run("demo-orderer-container-status", [*compose, "ps", "--all", "orderer"],
                check=False, quiet=True, record=True, timeout=12)
        run.run("demo-orderer-container-logs", [*compose, "logs", "--no-color", "--tail", "50", "orderer"],
                check=False, quiet=True, record=True, timeout=12)
        raise

    def peer_channel_info():
        return no_fail("demo-peer-channel-info", [*cli, "channel", "getinfo", "-c", CHANNEL])

    # Read the local peer's memberships before deciding whether to join again.
    wait_for("demo-peer", lambda: no_fail("demo-peer-channel-list", [*cli, "channel", "list"]).returncode == 0,
             timeout=100)
    if peer_channel_info().returncode:
        run.run("join-demo-peer", [*cli, "channel", "join", "-b", "/demo-artifacts/demo.block"])
    wait_for("demo-peer-channel", lambda: peer_channel_info().returncode == 0, timeout=100)
    installed = json.loads(run.run("query-demo-package", [*lc, "queryinstalled", "--output", "json"]).stdout)
    if package_id not in {r.get("package_id") for r in installed.get("installed_chaincodes", [])}:
        run.run("install-demo-package", [*lc, "install", "/demo-artifacts/receipts.tar.gz"], timeout=600)
    query = [*lc, "querycommitted", "-C", CHANNEL, "-n", CHAINCODE, "--output", "json"]
    committed = no_fail("query-demo-definition", query)
    if committed.returncode:
        run.run("approve-demo-definition", [*lc, "approveformyorg", *orderer, *definition,
                "--package-id", package_id], timeout=95)
        run.run("commit-demo-definition", [*lc, "commit", *orderer, *definition, *peers], timeout=95)
    observed = json.loads(run.run("verify-demo-definition", query).stdout)
    need(observed.get("sequence") == 1 and observed.get("version") == "1.0-demo", "UNEXPECTED_DEMO_DEFINITION")
    run.run("query-demo-chaincode-on-peer", [*cli, "chaincode", "query", "-C", CHANNEL,
            "-n", CHAINCODE, "-c", '{"Args":["GetActorRegistryDigest"]}'], timeout=150)


def http_json(path):
    try:
        with URL_OPENER.open(DEMO_URL + path, timeout=4) as response:
            return json.loads(response.read())
    except (OSError, URLError, ValueError):
        return {}


def launch(stage, tools, expected):
    os.umask(0o077)
    need(stage.is_dir() and stage.name.startswith("eal-generate-id-"), "EXPECTED_PREPARED_STAGE_DIRECTORY")
    need(all(c not in str(stage) + str(tools) for c in "$:\n\r"), "UNSUPPORTED_PATH_FOR_DOCKER_BINDS")
    source = stage / "source"
    runtime = stage / "isolated-demo"
    runtime.mkdir(mode=0o700, exist_ok=True)
    need(not runtime.is_symlink() and runtime.stat().st_mode & 0o077 == 0, "DEMO_DIRECTORY_MUST_BE_PRIVATE")
    project = "ealgenerate-" + sha(str(stage).encode())[:12]

    with (runtime / "launch.lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise DemoError("DEMO_ALREADY_STARTING") from error
        run = Commands(runtime / "logs")
        need(run.run("verify-reviewed-source", ["git", "-C", source, "rev-parse", "HEAD"]).stdout.strip() == SOURCE,
             "WRONG_DEMO_SOURCE_COMMIT")
        need(not run.run("verify-clean-demo-source", ["git", "-C", source, "status", "--porcelain"]).stdout.strip(),
             "DEMO_SOURCE_HAS_LOCAL_CHANGES")
        registry, count = pool_digest(stage)
        need(registry == expected, "STAGED_DEMO_REGISTRY_SHA256_MISMATCH")
        need((tools / "config/core.yaml").is_file(), "FABRIC_SAMPLES_CONFIG_NOT_FOUND")
        for binary in ("cryptogen", "configtxgen", "peer", "osnadmin"):
            need(os.access(tools / "bin" / binary, os.X_OK), f"FABRIC_TOOL_NOT_FOUND:{binary}")
        need(shutil.which("go") is not None, "GO_1_22_OR_NEWER_REQUIRED")
        version = run.run("go-toolchain-version", ["go", "version"]).stdout
        match = re.search(r"go(\d+)\.(\d+)", version)
        need(match is not None and (int(match[1]), int(match[2])) >= (1, 22), "GO_1_22_OR_NEWER_REQUIRED")
        run.run("docker-compose-version", ["docker", "compose", "version"])
        compose = ["docker", "compose", "--project-name", project, "--file", runtime / "compose.json"]
        port_path = runtime / "compose.json"
        for service, port in (("ui", UI_PORT), ("ipfs", IPFS_PORT)):
            if has_port(port):
                need(port_path.exists() and run.run("check-running-" + service, [
                    *compose, "ps", "--status", "running", "-q", service]).stdout.strip(), f"LOCAL_PORT_IN_USE:{port}")

        prep_identity(stage, runtime, run)
        package_id = build_package(stage, source, runtime, tools, registry, run)
        tags = prepare_images(source, project, run)
        save(port_path, json_text(compose_config(runtime, source, tools, tags, project)))
        run.run("check-isolation-compose-plan", [*compose, "config", "--quiet"])
        run.run("start-demo-fabric", [*compose, "up", "-d", "--pull", "never", "orderer", "peer"])
        activate_fabric(compose, run, package_id)
        run.run("start-demo-storage", [*compose, "up", "-d", "--pull", "never", "fhir-db", "ipfs"])
        wait_for("demo-postgres", lambda: run.run("demo-postgres-ready", [
            *compose, "exec", "-T", "fhir-db", "pg_isready", "-U", "ealdemo", "-d", "ealdemo"
        ], check=False, quiet=True, timeout=10).returncode == 0, timeout=100)
        run.run("start-demo-app", [*compose, "up", "-d", "--pull", "never", "fhir", "api", "ui"])
        wait_for("demo-api-and-fhir-profile-through-ui-proxy",
                 lambda: http_json("/backend/health").get("status") == "ok", timeout=540)
        api_query = ("from app.main import app; from app.clients.fabric import fabric_client; "
                     "assert '/demo-patients/generate' in app.openapi()['paths']; "
                     "print(fabric_client.query('GetActorRegistryDigest', []))")
        via_api = run.run("check-demo-gateway-and-registry", [*compose, "exec", "-T", "api", "python", "-c", api_query],
                          timeout=90).stdout.strip()
        need(via_api == registry, "ACTIVE_DEMO_REGISTRY_DOES_NOT_MATCH_POOL")
        print(f"DEMO=READY\nURL={DEMO_URL}/publish\nPATIENT_POOL={count}\nREGISTRY_SHA256={registry}", flush=True)
        print("ORIGINAL_EAL_CONTAINERS_CHANGED=NO", flush=True)
        print("STOP_DEMO=" + shlex.join(str(a) for a in [*compose, "stop"]), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, required=True, help="Directory from prepare_demo_patient_pool")
    parser.add_argument("--registry-sha256", required=True, help="REGISTRY_SHA256 printed by the pool preparer")
    parser.add_argument("--fabric-samples", type=Path, default=Path.home() / "fabric-samples")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", args.registry_sha256):
        parser.error("Expected a 64 character SHA-256 digest")
    stage = args.stage.resolve()
    try:
        launch(stage, args.fabric_samples.resolve(), args.registry_sha256)
    except (DemoError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("DEMO=INCOMPLETE\nERROR=" + str(error), file=sys.stderr)
        print(f"LOG_DIR={stage / 'isolated-demo/logs'}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
