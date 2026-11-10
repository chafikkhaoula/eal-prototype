#!/usr/bin/env python3
"""Prepare exact v2 artifacts without stopping services or submitting transactions.

The output is input to a subsequent coordinated activation, not an activation.
Run outside the checkout when the enrolled worktree still points to SOURCE_COMMIT.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from urllib.parse import urlsplit, urlunsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

SOURCE_COMMIT = "49105728a7303d263b44797365973678c6d15430"
REGISTRY_POLICY = "services/fabric/chaincode/receipts-go/actor_registry_policy.go"
CHAINCODE = "services/fabric/chaincode/receipts-go"
MSPS = [f"Org{i}MSP" for i in range(1, 5)]
PEERS = [
    ("peer0.org1.example.com", 7051, 1), ("peer1.org1.example.com", 8051, 1),
    ("peer0.org2.example.com", 9051, 2), ("peer1.org2.example.com", 10051, 2),
    ("peer0.org3.example.com", 11051, 3), ("peer1.org3.example.com", 12051, 3),
    ("peer0.org4.example.com", 13051, 4),
]
INFRA = ["couchdb0", "couchdb1", "orderer.example.com", "orderer2.example.com",
         "orderer3.example.com", "eal-hapi-fhir", "eal-hapi-postgres", "eal-ipfs"]
PUBLIC_SETTINGS = ["FABRIC_CHANNEL", "FABRIC_CHAINCODE", "FABRIC_CFG_PATH", "FABRIC_MSP_ID",
    "FABRIC_PEER_ADDRESS", "FABRIC_PEER_TLS_ROOTCERT_FILE", "FABRIC_ADMIN_MSP",
    "FABRIC_ENDORSING_PEERS", "FABRIC_ENDORSING_TLS_CERTS", "FABRIC_REQUIRED_ENDORSERS",
    "FABRIC_ORDERER_ADDRESS", "FABRIC_ORDERER_CA", "FABRIC_ORDERER_TLS_HOSTNAME",
    "FABRIC_CRYPTO_BASE", "HAPI_BASE_URL", "IPFS_API_URL", "PROFILE_URL", "PROFILE_VERSION",
    "RECEIPT_QUEUE_PATH"]


class PreparationError(RuntimeError):
    """Only bounded, nonsecret diagnostic codes reach the console/report."""


def require(condition, code):
    if not condition:
        raise PreparationError(code)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_private(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


class Commands:
    def __init__(self, logs):
        self.logs = logs

    def run(self, step, command, *, timeout=120, env=None, cwd=None):
        print("STEP=" + step, flush=True)
        path = self.logs / (step + ".log")
        # Build/test logs can contain sensitive configuration on unexpected failures.
        # Keep all raw output private; never print a command or its arguments.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as log:
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                       env=env, cwd=cwd)
            start, last = time.monotonic(), time.monotonic()
            try:
                while process.poll() is None:
                    now = time.monotonic()
                    if now - start > timeout:
                        raise PreparationError("COMMAND_TIMEOUT:" + step)
                    if now - last >= 30:
                        print("RUNNING=" + step, flush=True)
                        last = now
                    time.sleep(0.2)
                require(process.returncode == 0, "COMMAND_FAILED:" + step)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
        return path.read_text(errors="replace").strip()


def verify_enrollment(repo, private, expected_hash):
    require(private.is_dir() and repo not in private.parents and private != repo,
            "PRIVATE_DIRECTORY_MUST_EXIST_OUTSIDE_REPOSITORY")
    require(private.stat().st_mode & 0o077 == 0, "PRIVATE_DIRECTORY_PERMISSIONS")
    env_path = private / "api.env"
    require(env_path.is_file() and env_path.stat().st_mode & 0o077 == 0, "PRIVATE_ENV_PERMISSIONS")
    lines = env_path.read_text().splitlines()
    env = dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))
    require(set(env) == {"EAL_AUTH_SECRET", "EAL_IDENTITY_DIRECTORY"}, "PRIVATE_ENV_SCHEMA")
    require(len(env["EAL_AUTH_SECRET"].encode()) >= 32, "SESSION_SECRET_TOO_SHORT")
    identity = Path(env["EAL_IDENTITY_DIRECTORY"]).resolve()
    require(identity == (repo / "services/api/data/identity").resolve(), "IDENTITY_DIRECTORY_MISMATCH")
    raw = (identity / "actors.json").read_bytes()
    require(digest(raw) == expected_hash, "REGISTRY_DIGEST_MISMATCH")
    policy = (repo / REGISTRY_POLICY).read_text()
    expected_policy = "package main\n\n// Operator-enrolled PUBLIC keys only.\nconst trustedActorsJSON = " + json.dumps(raw.decode()) + "\n"
    require(policy == expected_policy, "COMPILED_REGISTRY_MISMATCH")
    registry = json.loads(raw)
    require(set(registry) == {"schema", "actors"} and registry["schema"] == "EAL_ACTOR_REGISTRY_V1",
            "REGISTRY_SCHEMA")
    actors = registry["actors"]
    require(isinstance(actors, list) and len(actors) > 0, "EMPTY_REGISTRY")
    require(len({a["actorId"] for a in actors}) == len(actors), "DUPLICATE_ACTOR")
    for actor in actors:
        require(actor.get("enabled") is True and actor.get("patients"), "INVALID_ACTOR_SCOPE")
        key = serialization.load_der_public_key(base64.urlsafe_b64decode(actor["publicKeySPKI"] + "=="))
        require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1),
                "INVALID_ACTOR_PUBLIC_KEY")
    users_path = identity / "users.json"
    require(users_path.stat().st_mode & 0o077 == 0, "USERS_FILE_PERMISSIONS")
    users = json.loads(users_path.read_text())["users"]
    by_actor = {a["actorId"]: a for a in actors}
    require(len(users) == len(actors) and {u["actorId"] for u in users} == set(by_actor), "USERS_REGISTRY_MISMATCH")
    require(len({u["username"] for u in users}) == len(users), "DUPLICATE_USERNAME")
    for user in users:
        require(user.get("enabled") is True and user["role"] == by_actor[user["actorId"]]["role"]
                and user.get("passwordHash", "").startswith("pbkdf2_sha256$600000$"), "INVALID_USER_ENROLLMENT")
    return {"actors": len(actors), "patients": sorted({p for a in actors for p in a["patients"]}),
            "registrySHA256": expected_hash, "identityDirectory": str(identity)}


def freeze_source(repo, destination, run):
    head = run.run("source-commit", ["git", "-C", str(repo), "rev-parse", "HEAD"])
    require(head == SOURCE_COMMIT, "REVIEWED_SOURCE_COMMIT_MISMATCH")
    dirty = run.run("source-changes", ["git", "-C", str(repo), "diff", "--name-only", "HEAD", "--"])
    require(set(dirty.splitlines()) <= {REGISTRY_POLICY}, "UNREVIEWED_TRACKED_SOURCE_CHANGES")
    # Git tracked files only: neither enrollment passwords nor .env/node_modules
    # or arbitrary untracked files enter Docker contexts or the chaincode package.
    files = run.run("source-files", ["git", "-C", str(repo), "ls-tree", "-r", "-z", "--full-tree", SOURCE_COMMIT])
    rows = files.rstrip("\0").split("\0")
    manifest = []
    for row in rows:
        meta, name = row.split("\t", 1)
        mode, kind, blob = meta.split()
        require(mode in {"100644", "100755"} and kind == "blob", "UNSUPPORTED_SOURCE_ENTRY")
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts, "UNSAFE_SOURCE_PATH")
        source = repo / relative
        require(source.is_file() and not source.is_symlink(), "MISSING_OR_SYMLINKED_SOURCE")
        data = source.read_bytes()
        actual_blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        require(name == REGISTRY_POLICY or actual_blob == blob, "SOURCE_CHANGED_WHILE_FREEZING")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o755 if mode == "100755" else 0o644)
        manifest.append({"path": name, "sha256": digest(data), "mode": mode})
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    return {"commit": head, "sourceSHA256": digest(canonical), "files": manifest}


def public_container(container):
    config, host = container["Config"], container["HostConfig"]
    labels = config.get("Labels") or {}
    return {"name": container["Name"].lstrip("/"), "id": container["Id"], "image": container["Image"],
        "status": container["State"]["Status"], "oom": container["State"].get("OOMKilled", False),
        "project": labels.get("com.docker.compose.project"), "service": labels.get("com.docker.compose.service"),
        "networks": {name: {"aliases": value.get("Aliases"), "ip": value.get("IPAddress")}
                     for name, value in container["NetworkSettings"]["Networks"].items()},
        "ports": host.get("PortBindings"), "mounts": [
            {key: mount.get(key) for key in ("Type", "Name", "Source", "Destination", "RW", "Propagation")}
            for mount in container.get("Mounts", [])]}


def public_probe(probe):
    settings = {}
    for name in PUBLIC_SETTINGS:
        if name not in probe["settings"]:
            continue
        value = probe["settings"][name]
        if isinstance(value, str) and "://" in value:
            url = urlsplit(value)
            # A deployed URL can contain credentials even if its setting name
            # is normally public. User info, queries and fragments stay private.
            host = url.hostname or ""
            if ":" in host:
                host = "[" + host + "]"
            if url.port:
                host += ":" + str(url.port)
            value = urlunsplit((url.scheme, host, url.path, "", ""))
        settings[name] = value
    return {key: probe[key] for key in ("definitions", "gatewayMSP", "gatewayCertificateSHA256", "peerBinarySHA256")} | {"settings": settings}


def validate_definition_probe(probe, gateway_policy):
    def pin(name):
        match = re.search(r"const " + name + r' = "([^"]+)"', gateway_policy)
        require(match is not None, "SOURCE_GATEWAY_POLICY_MISSING")
        return match[1]
    require(probe["gatewayMSP"] == pin("gatewayMSPID")
            and probe["gatewayCertificateSHA256"] == pin("gatewayCertificateSHA256"), "GATEWAY_PIN_MISMATCH")
    require(probe["settings"]["FABRIC_CHANNEL"] == "mychannel"
            and probe["settings"]["FABRIC_CHAINCODE"] == "receipts", "UNEXPECTED_CHANNEL_OR_CHAINCODE")
    expected_names = {p[0] for p in PEERS}
    require(set(probe["definitions"]) == expected_names, "INCOMPLETE_PEER_DEFINITIONS")
    definitions = list(probe["definitions"].values())
    first = definitions[0]
    require(first.get("version") == "1.10" and first.get("sequence") == 10, "EXPECTED_1_10_SEQUENCE_10")
    require(first.get("endorsement_plugin") == "escc" and first.get("validation_plugin") == "vscc"
            and first.get("collections") in ({}, None) and not first.get("init_required", False), "UNSUPPORTED_CURRENT_DEFINITION")
    require(first.get("validation_parameter") == "EiAvQ2hhbm5lbC9BcHBsaWNhdGlvbi9FbmRvcnNlbWVudA==",
            "APPLICATION_ENDORSEMENT_POLICY_CHANGED")
    for definition in definitions:
        require(definition == first, "PEER_DEFINITION_DISAGREEMENT")
        require(all(definition.get("approvals", {}).get(msp) is True for msp in MSPS), "MISSING_CURRENT_ORG_APPROVAL")
    return first


PROBE = r'''
import hashlib,json,ssl,subprocess
from pathlib import Path
from app.clients.fabric import fabric_client
from app.core.config import settings
peers=PEERS_LITERAL
definitions={}
for name,port,org in peers:
    cert=f"{settings.FABRIC_CRYPTO_BASE}/peerOrganizations/org{org}.example.com/peers/{name}/tls/ca.crt"
    env=fabric_client._peer_env(peer_address=f"{name}:{port}",peer_tls_cert=cert)
    result=subprocess.run(["peer","lifecycle","chaincode","querycommitted","--channelID",settings.FABRIC_CHANNEL,
        "--name",settings.FABRIC_CHAINCODE,"--output","json"],env=env,capture_output=True,text=True,timeout=45,check=True)
    definitions[name]=json.loads(result.stdout)
certificates=[p for p in (Path(settings.FABRIC_ADMIN_MSP)/"signcerts").iterdir() if p.is_file()]
if len(certificates)!=1: raise RuntimeError("Expected one gateway certificate")
der=ssl.PEM_cert_to_DER_cert(certificates[0].read_text())
print(json.dumps({"definitions":definitions,"gatewayMSP":settings.FABRIC_MSP_ID,
    "gatewayCertificateSHA256":hashlib.sha256(der).hexdigest(),
    "peerBinarySHA256":hashlib.sha256(Path("/fabric/bin/peer").read_bytes()).hexdigest(),
    "settings":{name:getattr(settings,name) for name in PUBLIC_SETTINGS_LITERAL}}))
'''.replace("PEERS_LITERAL", repr(PEERS)).replace("PUBLIC_SETTINGS_LITERAL", repr(PUBLIC_SETTINGS))


def prepare(repo, private, expected_hash, output, run_factory=Commands):
    enrollment = verify_enrollment(repo, private, expected_hash)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    state = private / ("activation-preparation-" + stamp)
    state.mkdir(mode=0o700)
    logs = state / "logs"
    logs.mkdir(mode=0o700)
    run = run_factory(logs)
    report = {"schema": "EAL_V2_ACTIVATION_PREPARATION_V1", "capturedAt": stamp,
              "result": "INCOMPLETE", "servicesChanged": False, "newLedgerTransactions": 0,
              "enrollment": enrollment, "privateStateDirectory": str(state)}
    try:
        snapshot = state / "source"
        report["source"] = freeze_source(repo, snapshot, run)
        names = ["eal-api", "eal-ui", *INFRA, *(p[0] for p in PEERS)]
        inspected = json.loads(run.run("inspect-existing", ["docker", "inspect", *names]))
        require(len(inspected) == len(names), "CONTAINER_INVENTORY_MISMATCH")
        require({c["Name"].lstrip("/") for c in inspected} == set(names), "CONTAINER_NAMES_MISMATCH")
        report["containers"] = [public_container(c) for c in inspected]
        require(all(c["State"]["Status"] == "running" for c in inspected), "REQUIRED_CONTAINER_STOPPED")
        by_name = {c["Name"].lstrip("/"): c for c in inspected}
        apps = [by_name["eal-api"], by_name["eal-ui"]]
        projects = {c["Config"].get("Labels", {}).get("com.docker.compose.project") for c in apps}
        require(len(projects) == 1 and None not in projects, "COMPOSE_PROJECT_MISMATCH")
        report["composeProject"] = projects.pop()
        write_private(state / "application-containers.private.json", json.dumps(apps).encode())
        probe = json.loads(run.run("query-seven-peers", ["docker", "exec", "eal-api", "python", "-c", PROBE], timeout=420))
        report["currentDefinition"] = validate_definition_probe(probe, (snapshot / CHAINCODE / "gateway_identity_policy.go").read_text())
        report["deployment"] = public_probe(probe)
        go = shutil.which("go")
        go_image = None
        if go is None:
            # No system installation is required. This operator-only image never
            # receives private signing keys or a network connection when running.
            run.run("pull-go-toolchain", ["docker", "pull", "golang:1.26-bookworm"], timeout=900)
            go_image = run.run("image-id-go-toolchain", ["docker", "image", "inspect", "golang:1.26-bookworm", "--format", "{{.Id}}"])
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", go_image), "INVALID_GO_IMAGE_ID")
            report["goToolchainImage"] = {"tag": "golang:1.26-bookworm", "id": go_image}
            version = run.run("go-version", ["docker", "run", "--rm", "--network", "none", go_image, "go", "version"])
        else:
            version = run.run("go-version", [go, "version"])
        match = re.search(r"go(\d+)\.(\d+)", version)
        require(match is not None and (int(match[1]), int(match[2])) >= (1, 22), "GO_1_22_OR_NEWER_REQUIRED")
        report["goVersion"] = version
        goenv = os.environ.copy()
        goenv.update({"GOTOOLCHAIN": "local", "GOWORK": "off", "GOPROXY": "off", "GOSUMDB": "off", "GOFLAGS": "-mod=vendor"})
        tool_prefix = []
        if go_image:
            tool_prefix = ["docker", "run", "--rm", "--network", "none",
                "--mount", "type=bind,source=" + str(snapshot) + ",target=/review,readonly",
                "--workdir", "/review/" + CHAINCODE]
            for key in ("GOTOOLCHAIN", "GOWORK", "GOPROXY", "GOSUMDB", "GOFLAGS"):
                tool_prefix += ["--env", key + "=" + goenv[key]]
            run.run("go-tests", [*tool_prefix, go_image, "go", "test", "-mod=vendor", "./..."], timeout=900)
        else:
            goenv["PATH"] = str(Path(go).resolve().parent) + os.pathsep + goenv.get("PATH", "")
            run.run("go-tests", [go, "test", "-mod=vendor", "./..."], cwd=snapshot / CHAINCODE, env=goenv, timeout=900)
        mounts = {m["Destination"]: m for m in by_name["eal-api"]["Mounts"]}
        peer = Path(mounts["/fabric/bin"]["Source"]) / "peer"
        config = Path(mounts["/fabric/config"]["Source"])
        # Docker Desktop may expose daemon-only bind paths. Copy only the public
        # CLI and keep core.yaml private; actor/gateway private keys are not copied.
        if not peer.is_file():
            peer = state / "peer"
            run.run("copy-peer-cli", ["docker", "cp", "eal-api:/fabric/bin/peer", str(peer)])
            peer.chmod(0o700)
        require(digest(peer.read_bytes()) == probe["peerBinarySHA256"], "PEER_CLI_BINARY_MISMATCH")
        if not (config / "core.yaml").is_file():
            config = state / "fabric-config"
            config.mkdir(mode=0o700)
            run.run("copy-peer-config", ["docker", "cp", "eal-api:" + probe["settings"]["FABRIC_CFG_PATH"] + "/core.yaml", str(config / "core.yaml")])
            (config / "core.yaml").chmod(0o600)
        goenv["FABRIC_CFG_PATH"] = str(config)
        label = "receipts_1.11_" + expected_hash[:12]
        package = state / "receipts-1.11.tar.gz"
        if go_image:
            package_directory = state / "package"
            package_directory.mkdir(mode=0o700)
            package = package_directory / package.name
            packaging_prefix = [*tool_prefix,
                "--mount", "type=bind,source=" + str(peer) + ",target=/operator/peer,readonly",
                "--mount", "type=bind,source=" + str(config) + ",target=/operator-config,readonly",
                "--mount", "type=bind,source=" + str(package_directory) + ",target=/out",
                "--env", "FABRIC_CFG_PATH=/operator-config", "--entrypoint", "/operator/peer", go_image]
            run.run("package-chaincode", [*packaging_prefix, "lifecycle", "chaincode", "package", "/out/" + package.name,
                    "--path", "/review/" + CHAINCODE, "--lang", "golang", "--label", label], timeout=300)
            package_id = run.run("calculate-package-id", [*packaging_prefix, "lifecycle", "chaincode", "calculatepackageid", "/out/" + package.name])
        else:
            run.run("package-chaincode", [str(peer), "lifecycle", "chaincode", "package", str(package),
                    "--path", str(snapshot / CHAINCODE), "--lang", "golang", "--label", label], env=goenv, timeout=300)
            package_id = run.run("calculate-package-id", [str(peer), "lifecycle", "chaincode", "calculatepackageid", str(package)], env=goenv)
        require(package_id == label + ":" + digest(package.read_bytes()), "PACKAGE_ID_MISMATCH")
        report["chaincodePackage"] = {"path": str(package), "label": label, "packageId": package_id,
                                      "version": "1.11", "sequence": 11}
        images = {}
        for service in ("api", "ui"):
            tag = "eal-" + service + ":v2-" + stamp.lower()
            run.run("build-" + service, ["docker", "build", "--progress", "plain", "--tag", tag,
                "--label", "org.opencontainers.image.revision=" + SOURCE_COMMIT,
                "--label", "eal.source-sha256=" + report["source"]["sourceSHA256"],
                "--label", "eal.registry-sha256=" + expected_hash,
                str(snapshot / "services" / service)], timeout=1800)
            image_id = run.run("image-id-" + service, ["docker", "image", "inspect", tag, "--format", "{{.Id}}"])
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id), "INVALID_IMAGE_ID")
            images[service] = {"tag": tag, "id": image_id}
            # The UI Dockerfile already runs its production build. Run API tests
            # in the actual new image, without a network or enrolled identities.
            if service == "api":
                result = run.run("api-image-tests", ["docker", "run", "--rm", "--network", "none",
                    "--mount", "type=bind,source=" + str(snapshot) + ",target=/review,readonly",
                    "--env", "PYTHONPATH=/app:/review", "--entrypoint", "python", image_id,
                    "-m", "unittest", "discover", "-s", "/review/services/api/tests", "-v"], timeout=600)
                matched = re.search(r"Ran (\d+) tests? in .*\n\s*OK\s*$", result)
                require(matched is not None, "API_TEST_SUMMARY_MISSING")
                report["apiTestCount"] = int(matched[1])
        report["images"] = images
        # Detect edits/races after freezing and preserve a repeatable immutable input.
        current = verify_enrollment(repo, private, expected_hash)
        require(current == enrollment, "ENROLLMENT_CHANGED_DURING_PREPARATION")
        report["checks"] = {"enrollment": "PASS", "gatewayPin": "PASS", "sevenPeerDefinitions": "PASS",
                            "goTests": "PASS", "apiImageTests": "PASS", "uiProductionBuild": "PASS"}
        report["result"] = "PREPARED"
        write_private(state / "prepared-report.json", json.dumps(report, indent=2).encode())
    except BaseException as error:
        report["error"] = str(error) if isinstance(error, PreparationError) else type(error).__name__
        raise
    finally:
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("x") as stream:
            json.dump(report, stream, indent=2)
        print("REPORT=" + str(output), flush=True)
        print("PREPARATION=" + report["result"], flush=True)
        print("SERVICES_CHANGED=NO\nNEW_LEDGER_TRANSACTIONS=0", flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--private-dir", type=Path, required=True)
    parser.add_argument("--registry-sha256", required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", args.registry_sha256):
        parser.error("Expected a SHA-256 hexadecimal registry digest")
    repo, private = args.repo.resolve(), args.private_dir.resolve()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = args.output or Path.home() / "eal-experiment-runs" / ("v2-preparation-" + stamp + ".json")
    if output.exists():
        parser.error("Previous reports are never overwritten")
    try:
        report = prepare(repo, private, args.registry_sha256, output)
    except Exception as error:
        code = str(error) if isinstance(error, PreparationError) else type(error).__name__
        print("ERROR=" + code, flush=True)
        return 1
    print("REGISTRY_SHA256=" + report["enrollment"]["registrySHA256"])
    print("PACKAGE_ID=" + report["chaincodePackage"]["packageId"])
    print("API_IMAGE_TESTS=PASS|COUNT=" + str(report["apiTestCount"]))
    print("UI_PRODUCTION_BUILD=PASS")
    print("NEXT_ACTION=REVIEW_PREPARED_ACTIVATION_INPUTS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
