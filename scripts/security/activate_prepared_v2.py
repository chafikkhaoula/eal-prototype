#!/usr/bin/env python3
"""Activate reviewed v2 artifacts; preserve infrastructure, data and old containers.

Lifecycle submissions are journaled BEFORE sending. An unobserved submission is
reconciled by queries and is never automatically broadcast a second time.
"""
import argparse
import copy
from datetime import datetime, timezone
import fcntl
import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tarfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

try:
    from prepare_activation_v2 import (CHAINCODE, INFRA, MSPS, PEERS, SOURCE_COMMIT,
        PreparationError, digest, require, verify_enrollment, write_private)
except ModuleNotFoundError:
    from scripts.security.prepare_activation_v2 import (CHAINCODE, INFRA, MSPS, PEERS, SOURCE_COMMIT,
        PreparationError, digest, require, verify_enrollment, write_private)

OWNER = "eal.activation.preparation-sha256"
CONFIG_KEYS = {"Hostname", "Domainname", "User", "ExposedPorts", "Env", "Cmd", "Healthcheck", "ArgsEscaped",
    "Image", "Volumes", "WorkingDir", "Entrypoint", "NetworkDisabled", "OnBuild", "Labels", "StopSignal", "StopTimeout", "Shell"}
SLEEP = ["python", "-u", "-c", "import time; time.sleep(2147483647)"]
PROBE_SLEEP = ["python", "-u", "-c", "import signal,sys,time; signal.signal(signal.SIGTERM,lambda *_:sys.exit(0)); time.sleep(2147483647)"]
PROBE_DATA_TMPFS = {"Type": "tmpfs", "Target": "/app/data", "ReadOnly": False,
                    "TmpfsOptions": {"SizeBytes": 1024 * 1024, "Mode": 0o700}}
POLICY = "EiAvQ2hhbm5lbC9BcHBsaWNhdGlvbi9FbmRvcnNlbWVudA=="
DESKTOP_BIND_SOURCE = re.compile(r"/run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/[^/]+/[0-9a-f]{64}")
DESKTOP_BIND_DESTINATIONS = {"/fabric/config", "/fabric/organizations"}

# Run inside isolated, read-only mount donors. File bytes (including gateway
# crypto) never leave a container; only aggregate digests/metadata are returned.
# Descriptor-relative traversal never follows symlinks or opens special files.
BIND_FINGERPRINT_CODE = r'''
import hashlib,json,os,stat,sys
MAX_ENTRIES=20000
MAX_BYTES=128*1024*1024
def signature(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def fingerprint(root):
    rows=[]; total=0
    def visit(fd,relative):
        nonlocal total
        before=os.fstat(fd)
        if not stat.S_ISDIR(before.st_mode): raise RuntimeError("EXPECTED_DIRECTORY")
        rows.append([relative,"directory",before.st_mode,before.st_uid,before.st_gid])
        for name in sorted(os.listdir(fd)):
            if len(rows)>=MAX_ENTRIES: raise RuntimeError("TREE_ENTRY_LIMIT")
            path=relative+"/"+name
            info=os.stat(name,dir_fd=fd,follow_symlinks=False)
            common=[path,info.st_mode,info.st_uid,info.st_gid]
            if stat.S_ISDIR(info.st_mode):
                child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                try:
                    if signature(os.fstat(child))!=signature(info): raise RuntimeError("TREE_CHANGED")
                    visit(child,path)
                finally: os.close(child)
            elif stat.S_ISREG(info.st_mode):
                child=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
                try:
                    if signature(os.fstat(child))!=signature(info): raise RuntimeError("TREE_CHANGED")
                    h=hashlib.sha256(); size=0
                    while True:
                        block=os.read(child,1024*1024)
                        if not block: break
                        total+=len(block); size+=len(block)
                        if total>MAX_BYTES: raise RuntimeError("TREE_BYTE_LIMIT")
                        h.update(block)
                    if signature(os.fstat(child))!=signature(info) or size!=info.st_size: raise RuntimeError("TREE_CHANGED")
                    rows.append(common+["file",size,h.hexdigest()])
                finally: os.close(child)
            elif stat.S_ISLNK(info.st_mode):
                rows.append(common+["symlink",os.readlink(name,dir_fd=fd)])
            else: raise RuntimeError("SPECIAL_FILE_REJECTED")
        if signature(os.fstat(fd))!=signature(before): raise RuntimeError("TREE_CHANGED")
    rootfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(rootfd); visit(rootfd,"")
        raw=json.dumps(rows,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
        return {"device":info.st_dev,"inode":info.st_ino,"entries":len(rows),"bytes":total,
                "sha256":hashlib.sha256(raw).hexdigest()}
    finally: os.close(rootfd)
roots=json.load(sys.stdin)["paths"]
if not isinstance(roots,list) or not roots or len(set(roots))!=len(roots): raise RuntimeError("INVALID_ROOTS")
print(json.dumps({root:fingerprint(root) for root in roots},sort_keys=True))
'''


class Calls:
    def __init__(self, directory):
        self.directory, self.serial = directory, 0
        directory.mkdir(exist_ok=True, mode=0o700)

    def run(self, step, args, payload=None, timeout=120):
        self.serial += 1
        print("STEP=" + step, flush=True)
        path = self.directory / f"{time.time_ns()}-{self.serial:04d}-{step}.log"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            process = subprocess.Popen(args, stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
                                       stdout=stream, stderr=subprocess.STDOUT)
            try:
                if payload is not None:
                    process.stdin.write(json.dumps(payload).encode()); process.stdin.close()
                start = last = time.monotonic()
                while process.poll() is None:
                    now = time.monotonic()
                    if now - start > timeout:
                        raise PreparationError("TRANSPORT_TIMEOUT:" + step)
                    if now - last > 30:
                        print("RUNNING=" + step, flush=True); last = now
                    time.sleep(.2)
                require(process.returncode == 0, "COMMAND_FAILED:" + step)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try: process.wait(timeout=5)
                    except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
        return path.read_text(errors="replace").strip()


class Engine:
    """JSON over the current local Docker Unix socket; no shell interpolation."""
    def __init__(self, endpoint):
        parsed = urlsplit(endpoint)
        require(parsed.scheme == "unix" and not parsed.netloc, "LOCAL_DOCKER_UNIX_SOCKET_REQUIRED")
        self.path = parsed.path
        self.prefix = ""
        version = self.call("GET", "/version")
        maximum = tuple(map(int, version["ApiVersion"].split(".")))
        minimum = tuple(map(int, version.get("MinAPIVersion", "1.24").split(".")))
        require(minimum <= (1, 45) <= maximum, "DOCKER_API_1_45_REQUIRED")
        self.prefix = "/v1.45"

    def call(self, method, path, body=None, missing=False):
        connection = http.client.HTTPConnection("localhost", timeout=30)
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.settimeout(30)
        try:
            connection.sock.connect(self.path)
            data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
            connection.request(method, self.prefix + path, body=data, headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(16 * 1024**2 + 1)
            require(len(raw) <= 16 * 1024**2, "DOCKER_RESPONSE_TOO_LARGE")
            if response.status == 404 and missing:
                return None
            require(200 <= response.status < 300 or response.status == 304, "DOCKER_HTTP_" + str(response.status))
            return json.loads(raw) if raw else {}
        finally:
            connection.close()

    def inspect(self, name, missing=False):
        return self.call("GET", "/containers/" + quote(name, safe="") + "/json", missing=missing)

    def image(self, image):
        return self.call("GET", "/images/" + quote(image, safe="") + "/json")


def atomic_json(path, value):
    temporary = path.with_name(path.name + ".new")
    if temporary.exists(): temporary.unlink()
    write_private(temporary, json.dumps(value, indent=2).encode())
    os.replace(temporary, path)
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)


def definition_matches(value, sequence):
    return (value.get("sequence") == sequence and value.get("version") == ("1.10" if sequence == 10 else "1.11")
        and value.get("endorsement_plugin") == "escc" and value.get("validation_plugin") == "vscc"
        and value.get("validation_parameter") == POLICY and value.get("collections") in ({}, None)
        and not value.get("init_required", False))


def package_ids(value):
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "package_id": found.append(item)
            else: found.extend(package_ids(item))
    elif isinstance(value, list):
        for item in value: found.extend(package_ids(item))
    return found


def merged_config(old, old_image, new_image, overrides):
    config = {key: copy.deepcopy(value) for key, value in old["Config"].items() if key in CONFIG_KEYS}
    previous_defaults = dict(item.split("=", 1) for item in old_image["Config"].get("Env", []))
    current = dict(item.split("=", 1) for item in old["Config"].get("Env", []))
    values = dict(item.split("=", 1) for item in new_image["Config"].get("Env", []))
    values.update({key: value for key, value in current.items() if previous_defaults.get(key) != value})
    values.update(overrides)
    config["Env"] = [key + "=" + value for key, value in sorted(values.items())]
    for name in ("Cmd", "Entrypoint"):
        if config.get(name) == old_image["Config"].get(name):
            config[name] = copy.deepcopy(new_image["Config"].get(name))
    config["Image"] = new_image["Id"]
    return config


def clone_body(old, old_image, new_image, overrides, mounts, owner):
    require(not old["HostConfig"].get("AutoRemove"), "OLD_CONTAINER_AUTO_REMOVE_UNSUPPORTED")
    require(not old["Config"].get("NetworkDisabled"), "APPLICATION_NETWORK_DISABLED")
    for key in ("IpcMode", "PidMode", "NetworkMode"):
        require(not str(old["HostConfig"].get(key, "")).startswith("container:"), "SHARED_CONTAINER_NAMESPACE_REQUIRES_REVIEW")
    config = merged_config(old, old_image, new_image, overrides)
    config.setdefault("Labels", {})
    config["Labels"] = config["Labels"] or {}
    config["Labels"][OWNER] = owner
    config["Labels"].pop("com.docker.compose.config-hash", None)
    host = copy.deepcopy(old["HostConfig"])
    # Inherit existing effective mounts through the daemon. This preserves opaque
    # Docker Desktop WSL bind sources and original read-only flags/data volume.
    # Explicit named-volume mounts override only scripts, profile and enrollment.
    host.update({"Binds": None, "Mounts": mounts, "VolumesFrom": [old["Id"]],
                 "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0}, "ContainerIDFile": ""})
    endpoints = {}
    for name, endpoint in old["NetworkSettings"]["Networks"].items():
        endpoints[name] = {key: copy.deepcopy(endpoint[key]) for key in ("Aliases", "Links", "DriverOpts", "IPAMConfig") if endpoint.get(key) is not None}
    return {**config, "HostConfig": host, "NetworkingConfig": {"EndpointsConfig": endpoints}}


def inherited_mounts_match(old, candidate, replacements, bind_alias_verifier=None):
    before = {m["Destination"]: m for m in old.get("Mounts", [])}
    after = {m["Destination"]: m for m in candidate.get("Mounts", [])}
    require(set(after) == set(before) | set(replacements), "APPLICATION_MOUNT_SET_CHANGED")
    aliases = []
    for destination, mount in before.items():
        if destination in replacements: continue
        actual = after[destination]
        require(all(actual.get(key) == mount.get(key) for key in ("Type", "Name", "RW", "Propagation")), "PRESERVED_MOUNT_MISMATCH")
        if actual.get("Source") != mount.get("Source"):
            require(bind_alias_verifier is not None and destination in DESKTOP_BIND_DESTINATIONS
                and mount.get("Type") == "bind" and mount.get("RW") is False
                and DESKTOP_BIND_SOURCE.fullmatch(actual.get("Source") or "") is not None
                and candidate.get("HostConfig", {}).get("VolumesFrom") == [old["Id"]], "PRESERVED_MOUNT_MISMATCH")
            aliases.append(destination)
    for destination, volume in replacements.items():
        actual = after[destination]
        require(actual["Type"] == "volume" and actual["Name"] == volume and actual["RW"] is False, "ASSET_MOUNT_MISMATCH")
    if aliases:
        require(bind_alias_verifier(old, candidate, sorted(aliases)) is True, "BIND_ALIAS_PROOF_FAILED")


def verify_original_container(old, actual, maintenance):
    require(actual["Image"] == old["Image"] and actual["Config"] == old["Config"], "OLD_APPLICATION_CONFIGURATION_CHANGED")
    expected_host, current_host = copy.deepcopy(old["HostConfig"]), copy.deepcopy(actual["HostConfig"])
    if maintenance:
        # A power loss can happen between the two restart-policy updates.
        require(current_host.get("RestartPolicy") in (expected_host.get("RestartPolicy"), {"Name": "no", "MaximumRetryCount": 0}), "OLD_RESTART_POLICY_CHANGED")
        current_host["RestartPolicy"] = expected_host["RestartPolicy"]
    require(current_host == expected_host, "OLD_APPLICATION_HOST_CONFIGURATION_CHANGED")
    inherited_mounts_match(old, actual, {})
    require(set(actual["NetworkSettings"]["Networks"]) == set(old["NetworkSettings"]["Networks"]), "OLD_APPLICATION_NETWORKS_CHANGED")


def verify_packaged_registry(package, label, expected):
    with tarfile.open(package, "r:gz") as outer:
        metadata = json.load(outer.extractfile("metadata.json"))
        require(metadata.get("type") == "golang" and metadata.get("label") == label, "PACKAGE_METADATA_MISMATCH")
        member = outer.getmember("code.tar.gz")
        require(member.size <= 64 * 1024**2, "PACKAGE_CODE_TOO_LARGE")
        code = outer.extractfile(member).read()
    with tarfile.open(fileobj=io.BytesIO(code), mode="r:gz") as inner:
        policies = [m for m in inner.getmembers() if Path(m.name).name == "actor_registry_policy.go"]
        require(len(policies) == 1 and policies[0].isfile() and policies[0].size <= 1024**2, "PACKAGE_REGISTRY_NOT_UNIQUE")
        require(inner.extractfile(policies[0]).read() == expected, "PACKAGED_REGISTRY_MISMATCH")


class Activation:
    def __init__(self, report, report_hash, engine, calls, journal_path):
        self.report, self.owner, self.engine, self.calls, self.path = report, report_hash, engine, calls, journal_path
        self.state = json.loads(journal_path.read_text()) if journal_path.exists() else {"preparationSHA256": report_hash, "approvals": {}, "objects": {}}
        require(self.state["preparationSHA256"] == report_hash, "ACTIVATION_JOURNAL_MISMATCH")
        self.private = Path(report["privateStateDirectory"]).parent
        self.directory = journal_path.parent
        self.settings = report["deployment"]["settings"]
        self.package = report["chaincodePackage"]["packageId"]
        self.originals = json.loads((Path(report["privateStateDirectory"]) / "application-containers.private.json").read_text())
        self.old = {c["Config"]["Labels"]["com.docker.compose.service"]: c for c in self.originals}
        expected = {c["name"]: c for c in report["containers"]}
        require(len(self.originals) == 2 and set(self.old) == {"api", "ui"}, "ORIGINAL_APPLICATION_SNAPSHOT_REQUIRED")
        for role, container in self.old.items():
            require(container["Id"] == expected["eal-" + role]["id"] and container["Image"] == expected["eal-" + role]["image"], "ORIGINAL_APPLICATION_ID_MISMATCH")
        self.operator = None

    def save(self): atomic_json(self.path, self.state)

    def checked_object(self, name, body, slot):
        recorded = self.state["objects"].get(slot)
        existing = self.engine.inspect(recorded or name, missing=not bool(recorded))
        if existing:
            require((existing["Config"].get("Labels") or {}).get(OWNER) == self.owner and existing["Image"] == body["Image"], "UNEXPECTED_EXISTING_CONTAINER")
            identifier = existing["Id"]
        else:
            identifier = self.engine.call("POST", "/containers/create?name=" + quote(name, safe=""), body)["Id"]
        self.state["objects"][slot] = identifier; self.save()
        return identifier

    def start(self, container):
        if not self.engine.inspect(container)["State"]["Running"]:
            self.engine.call("POST", "/containers/" + container + "/start")

    def stop(self, container):
        if self.engine.inspect(container)["State"]["Running"]:
            self.engine.call("POST", "/containers/" + container + "/stop?t=25")

    def exec(self, step, container, code, payload=None, timeout=120):
        command = ["docker", "exec"] + (["-i"] if payload is not None else []) + [container, "python", "-c", code]
        return self.calls.run(step, command, payload=payload, timeout=timeout)

    def worker(self, peer, operation, arguments=None):
        payload = {"peer": peer, "operation": operation, "arguments": arguments or []}
        command = ["docker", "exec", "-i", self.operator, "python", "/tmp/eal-lifecycle-worker.py"]
        return json.loads(self.calls.run(operation + "-" + peer.split(".")[0] + "-" + peer.split(".")[1], command, payload, 650 if operation == "install" else 180))

    def cli(self, peer, operation, arguments=None):
        result = self.worker(peer, operation, arguments)
        require(result["code"] == 0, "PEER_OPERATION_FAILED:" + operation + ":" + peer)
        return json.loads(result["stdout"])

    def definitions(self):
        return {name: self.cli(name, "querycommitted", ["-C", "mychannel", "-n", "receipts", "-O", "json"]) for name, _, _ in PEERS}

    def wait_definitions(self, sequence, timeout=150):
        deadline = time.monotonic() + timeout
        while True:
            values = self.definitions()
            require(all(definition_matches(v, 10) or definition_matches(v, 11) for v in values.values()), "UNEXPECTED_COMMITTED_DEFINITION")
            if all(definition_matches(v, sequence) for v in values.values()): return values
            require(time.monotonic() < deadline, "COMMITTED_DEFINITION_NOT_OBSERVED")
            time.sleep(2)

    def definition_args(self):
        return ["-C", "mychannel", "-n", "receipts", "-v", "1.11", "--sequence", "11", "--endorsement-plugin", "escc",
                "--validation-plugin", "vscc", "--channel-config-policy", "/Channel/Application/Endorsement"]

    def ordering_args(self):
        return ["-o", self.settings["FABRIC_ORDERER_ADDRESS"], "--ordererTLSHostnameOverride", self.settings["FABRIC_ORDERER_TLS_HOSTNAME"],
                "--tls", "--cafile", self.settings["FABRIC_ORDERER_CA"], "--waitForEvent", "--waitForEventTimeout", "90s"]

    def approved(self, peer):
        result = self.worker(peer, "queryapproved", ["-C", "mychannel", "-n", "receipts", "--sequence", "11", "-O", "json"])
        if result["code"] != 0:
            message = result["stderr"].lower()
            if "could not fetch approved chaincode definition (name: 'receipts', sequence: '11') on channel 'mychannel'" in message:
                return False
            raise PreparationError("QUERY_APPROVED_UNAVAILABLE:" + peer)
        value = json.loads(result["stdout"])
        require(definition_matches(value, 11) and package_ids(value.get("source", {})) == [self.package], "TARGET_APPROVAL_MISMATCH:" + peer)
        return True

    def install_and_approve(self, submit=True):
        for name, _, _ in PEERS:
            def installed():
                values = self.cli(name, "queryinstalled", ["-O", "json"])
                return self.package in [v["package_id"] for v in values.get("installed_chaincodes", [])]
            if not installed():
                require(submit, "COMMITTED_PACKAGE_MISSING:" + name)
                result = self.worker(name, "install", ["/tmp/receipts-1.11.tar.gz"])
                require(installed(), "PACKAGE_INSTALL_NOT_OBSERVED:" + name)
            self.state.setdefault("installed", {})[name] = self.package; self.save()
        for org in range(1, 5):
            peer, msp = f"peer0.org{org}.example.com", f"Org{org}MSP"
            if not self.approved(peer):
                require(submit, "COMMITTED_APPROVAL_MISSING:" + msp)
                require(msp not in self.state["approvals"], "APPROVAL_SUBMISSION_UNRESOLVED:" + msp)
                self.state["approvals"][msp] = {"submitted": True}; self.save()
                self.worker(peer, "approveformyorg", [*self.definition_args(), "--package-id", self.package, *self.ordering_args()])
                deadline = time.monotonic() + 90
                while not self.approved(peer):
                    require(time.monotonic() < deadline, "APPROVAL_SUBMISSION_UNRESOLVED:" + msp)
                    time.sleep(2)
            self.state["approvals"][msp] = {"confirmed": True}; self.save()
        if submit:
            for org in range(1, 5):
                deadline = time.monotonic() + 90
                while True:
                    ready = self.cli(f"peer0.org{org}.example.com", "checkcommitreadiness", [*self.definition_args(), "-O", "json"])
                    if all(ready.get("approvals", {}).get(msp) is True for msp in MSPS): break
                    require(time.monotonic() < deadline, "FOUR_ORG_READINESS_MISMATCH")
                    time.sleep(2)

    def commit_once(self):
        values = self.definitions()
        if all(definition_matches(v, 11) for v in values.values()):
            require(self.state.get("commitIntent"), "UNRECORDED_TARGET_DEFINITION_REQUIRES_REVIEW")
        elif self.state.get("commitIntent"):
            self.wait_definitions(11)
        else:
            require(all(definition_matches(v, 10) for v in values.values()), "UNEXPECTED_PRECOMMIT_DEFINITION")
            self.state["commitIntent"] = True; self.save()
            args = [*self.definition_args(), *self.ordering_args()]
            for name, port, org in PEERS:
                if not name.startswith("peer0."): continue
                args += ["--peerAddresses", f"{name}:{port}", "--tlsRootCertFiles",
                         f"{self.settings['FABRIC_CRYPTO_BASE']}/peerOrganizations/org{org}.example.com/peers/{name}/tls/ca.crt"]
            # A lost reply is reconciled on the next run. Never resubmit an
            # unobserved lifecycle transaction under a fresh transaction ID.
            self.worker(PEERS[0][0], "commit", args)
            self.wait_definitions(11)
        self.state["definitionConfirmed"] = True; self.save()

    def create_assets(self, image):
        source = Path(self.report["privateStateDirectory"]) / "source"
        identity = Path(self.report["enrollment"]["identityDirectory"])
        assets = {"scripts": "/app-root/scripts", "profile": "/app-root/docs/ig-lite", "identity": "/app/data/identity"}
        volumes = {}
        for role in assets:
            name = "eal_v2_" + role + "_" + self.owner[:16]
            existing = self.engine.call("GET", "/volumes/" + name, missing=True)
            if existing:
                require((existing.get("Labels") or {}).get(OWNER) == self.owner, "UNEXPECTED_ASSET_VOLUME")
            else:
                self.engine.call("POST", "/volumes/create", {"Name": name, "Labels": {OWNER: self.owner}})
            volumes[role] = name
        mounts = [{"Type": "volume", "Source": volumes[role], "Target": target, "ReadOnly": False,
                   "VolumeOptions": {"NoCopy": True}} for role, target in assets.items()]
        env = self.api_environment(image)
        name = "eal-v2-assets-" + self.owner[:16]
        body = {"Image": image["Id"], "Entrypoint": None, "Cmd": SLEEP, "Env": [k + "=" + v for k, v in env.items()],
                "User": self.old["api"]["Config"].get("User") or image["Config"].get("User", ""),
                "Labels": {OWNER: self.owner}, "HostConfig": {"NetworkMode": "none", "Mounts": mounts,
                "RestartPolicy": {"Name": "no"}}}
        container = self.checked_object(name, body, "assets")
        self.start(container)
        copies = [(source / "scripts/.", "/app-root/scripts"), (source / "docs/ig-lite/.", "/app-root/docs/ig-lite")]
        # Path removes a terminal '/.'; append it explicitly for docker cp's
        # contents-only semantics (never create scripts/scripts).
        if not self.state.get("assetsReady"):
            for path, target in copies:
                self.calls.run("copy-" + target.split("/")[-1], ["docker", "cp", str(path) + "/.", container + ":" + target])
            for file in ("actors.json", "users.json"):
                self.calls.run("copy-" + file.replace(".", "-"), ["docker", "cp", str(identity / file), container + ":/app/data/identity/" + file])
        expected = {}
        for row in self.report["source"]["files"]:
            for prefix, target in (("scripts/", "/app-root/scripts/"), ("docs/ig-lite/", "/app-root/docs/ig-lite/")):
                if row["path"].startswith(prefix): expected[target + row["path"][len(prefix):]] = row["sha256"]
        expected["/app/data/identity/actors.json"] = self.report["enrollment"]["registrySHA256"]
        expected["/app/data/identity/users.json"] = digest((identity / "users.json").read_bytes())
        code = 'import json,sys,hashlib;from pathlib import Path\ne=json.load(sys.stdin)\na={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for root in ["/app-root/scripts","/app-root/docs/ig-lite","/app/data/identity"] for p in Path(root).rglob("*") if p.is_file()}\nassert a==e,"Runtime asset mismatch"\nfrom app.services.signed_requests import load_registry\nfrom app.core.auth import _users,_secret\n_secret();r,h=load_registry();assert len(r)==len(_users());print(json.dumps({"registrySHA256":h,"actors":len(r)}))'
        checked = json.loads(self.exec("verify-runtime-assets", container, code, expected))
        require(checked == {"registrySHA256": self.report["enrollment"]["registrySHA256"], "actors": self.report["enrollment"]["actors"]}, "RUNTIME_ENROLLMENT_MISMATCH")
        self.stop(container)
        self.state["assetsReady"] = True; self.save()
        return [{**m, "ReadOnly": True} for m in mounts], {assets[role]: volumes[role] for role in assets}

    def api_environment(self, image):
        old = self.old["api"]
        previous = self.engine.image(old["Image"])
        envfile = dict(line.split("=", 1) for line in (self.private / "api.env").read_text().splitlines() if line and not line.startswith("#"))
        overrides = {"EAL_AUTH_SECRET": envfile["EAL_AUTH_SECRET"], "EAL_AUTH_USERS_PATH": "/app/data/identity/users.json",
                     "EAL_ACTOR_REGISTRY_PATH": "/app/data/identity/actors.json"}
        return dict(item.split("=", 1) for item in merged_config(old, previous, image, overrides)["Env"])

    def mount_fingerprint(self, donor, paths, slot):
        # v1 probes inherited a read-only /app/data parent. An unstarted API
        # candidate also has /app/data/identity, whose mountpoint does not yet
        # exist in that parent. A private tmpfs supplies only the mountpoint;
        # the original data volume is not mounted or written by these probes.
        # Version the journal slot: old probes stay intact and are not adopted.
        slot += "-v2"
        name = "eal-v2-" + slot + "-" + self.owner[:16]
        body = {"Image": self.report["images"]["api"]["id"], "Entrypoint": None, "Cmd": PROBE_SLEEP,
            "User": "0", "Labels": {OWNER: self.owner}, "HostConfig": {"NetworkMode": "none",
                "VolumesFrom": [donor + ":ro"], "Mounts": [copy.deepcopy(PROBE_DATA_TMPFS)],
                "ReadonlyRootfs": True, "RestartPolicy": {"Name": "no"}}}
        container = self.checked_object(name, body, slot)
        actual = self.engine.inspect(container)
        host = actual["HostConfig"]
        require(host.get("NetworkMode") == "none" and host.get("ReadonlyRootfs") is True
            and host.get("VolumesFrom") == [donor + ":ro"] and not host.get("PortBindings")
            and not host.get("Privileged") and actual["Config"].get("Cmd") == PROBE_SLEEP
            and not actual["Config"].get("Entrypoint"), "MOUNT_PROBE_CONFIGURATION_CHANGED")
        overrides = host.get("Mounts") or []
        # Docker's Mount.ReadOnly is omitempty: an inspected writable tmpfs
        # omits the false field. An explicit true value must still fail.
        require(len(overrides) == 1 and overrides[0].get("ReadOnly", False) is False
            and all(overrides[0].get(key) == value
                for key, value in PROBE_DATA_TMPFS.items() if key != "ReadOnly"), "MOUNT_PROBE_TMPFS_CHANGED")
        mounts = {m["Destination"]: m for m in actual.get("Mounts", [])}
        parent = mounts.get("/app/data", {})
        require(parent.get("Type") == "tmpfs" and parent.get("RW") is True and not parent.get("Source")
            and all(m.get("RW") is False for path, m in mounts.items() if path != "/app/data")
            and all(mounts.get(path, {}).get("Type") == "bind" for path in paths), "MOUNT_PROBE_NOT_READ_ONLY")
        self.start(container)
        try:
            value = json.loads(self.exec("fingerprint-" + slot, container, BIND_FINGERPRINT_CODE,
                                         {"paths": paths}, timeout=120))
            require(set(value) == set(paths), "MOUNT_FINGERPRINT_ROOTS_CHANGED")
            for item in value.values():
                require(set(item) == {"device", "inode", "entries", "bytes", "sha256"}
                    and all(type(item[key]) is int and item[key] >= 0 for key in ("device", "inode", "entries", "bytes"))
                    and item["inode"] > 0 and item["entries"] > 0
                    and re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is not None, "INVALID_MOUNT_FINGERPRINT")
            return value
        finally:
            self.stop(container)

    def verify_desktop_bind_aliases(self, old, candidate, paths):
        # Both helpers inherit existing mounts through the daemon. No host bind
        # is reconstructed, and neither the old nor candidate API is started.
        before = self.mount_fingerprint(old["Id"], paths, "mount-probe-old")
        after = self.mount_fingerprint(candidate["Id"], paths, "mount-probe-api")
        require(before == after, "BIND_ALIAS_FILESYSTEM_OR_CONTENT_CHANGED")
        self.state["verifiedBindAliases"] = after; self.save()
        print("MOUNT_ALIAS_CHECK=PASS|COUNT=" + str(len(paths)), flush=True)
        return True

    def prepare_containers(self):
        require(not any(value.split(":", 1)[0] in {"api", "eal-api"} for value in self.old["ui"]["HostConfig"].get("ExtraHosts") or []), "PINNED_API_HOST_ENTRY_REQUIRES_REVIEW")
        images = {role: self.engine.image(data["id"]) for role, data in self.report["images"].items()}
        for image in images.values():
            labels = image["Config"].get("Labels") or {}
            require(labels.get("eal.registry-sha256") == self.report["enrollment"]["registrySHA256"]
                and labels.get("eal.source-sha256") == self.report["source"]["sourceSHA256"]
                and labels.get("org.opencontainers.image.revision") == SOURCE_COMMIT, "PREPARED_IMAGE_LABEL_MISMATCH")
        mounts, replacements = self.create_assets(images["api"])
        for role in ("api", "ui"):
            old = self.old[role]
            overrides = self.api_environment(images[role]) if role == "api" else {}
            body = clone_body(old, self.engine.image(old["Image"]), images[role], overrides, mounts if role == "api" else [], self.owner)
            name = "eal-v2-" + role + "-candidate-" + self.owner[:16]
            container = self.checked_object(name, body, role)
            actual = self.engine.inspect(container)
            inherited_mounts_match(old, actual, replacements if role == "api" else {},
                                   bind_alias_verifier=self.verify_desktop_bind_aliases)
            require(actual["HostConfig"]["PortBindings"] == old["HostConfig"]["PortBindings"], "PORT_BINDINGS_CHANGED")
            require(set(actual["NetworkSettings"]["Networks"]) == set(old["NetworkSettings"]["Networks"]), "APPLICATION_NETWORKS_CHANGED")
            for network, endpoint in old["NetworkSettings"]["Networks"].items():
                require(set(endpoint.get("Aliases") or []) <= set(actual["NetworkSettings"]["Networks"][network].get("Aliases") or []), "APPLICATION_DNS_ALIASES_CHANGED")
            self.state["objects"][role] = container; self.save()
        operator = "eal-v2-operator-" + self.owner[:16]
        env = self.api_environment(images["api"])
        body = {"Image": images["api"]["Id"], "Entrypoint": None, "Cmd": SLEEP,
            "Env": [k + "=" + v for k, v in env.items()], "WorkingDir": "/app", "Labels": {OWNER: self.owner},
            "HostConfig": {"NetworkMode": "fabric_test", "VolumesFrom": [self.old["api"]["Id"] + ":ro"], "RestartPolicy": {"Name": "no"}},
            "NetworkingConfig": {"EndpointsConfig": {"fabric_test": {"Aliases": [operator]}}}}
        self.operator = self.checked_object(operator, body, "operator")
        self.start(self.operator)
        self.calls.run("copy-worker", ["docker", "cp", str(Path(__file__).with_name("lifecycle_v2_worker.py")), self.operator + ":/tmp/eal-lifecycle-worker.py"])
        self.calls.run("copy-package", ["docker", "cp", self.report["chaincodePackage"]["path"], self.operator + ":/tmp/receipts-1.11.tar.gz"])
        require(self.cli_identity(), "OPERATOR_IDENTITY_MISMATCH")

    def cli_identity(self):
        for name, _, org in PEERS:
            identity = self.worker(name, "identity")
            require(identity["msp"] == f"Org{org}MSP" and identity["peerBinarySHA256"] == self.report["deployment"]["peerBinarySHA256"], "OPERATOR_CLI_OR_MSP_CHANGED")
            if org == 1:
                require(identity["certificateSHA256"] == self.report["deployment"]["gatewayCertificateSHA256"], "OPERATOR_GATEWAY_PIN_CHANGED")
        return True

    def maintenance(self):
        self.state["maintenanceStarted"] = True; self.save()
        for role in ("ui", "api"):
            old = self.old[role]["Id"]
            self.engine.call("POST", "/containers/" + old + "/update", {"RestartPolicy": {"Name": "no"}})
            self.stop(old)
        if not self.state.get("dataBackup"):
            backup = self.worker(PEERS[0][0], "backup-api-data")
            target = self.directory / "api-data-before-v2.tar.gz"
            self.calls.run("save-api-data-backup", ["docker", "cp", self.operator + ":" + backup["path"], str(target)])
            target.chmod(0o600)
            require(digest(target.read_bytes()) == backup["sha256"], "API_DATA_BACKUP_DIGEST_MISMATCH")
            with target.open("rb") as stream: os.fsync(stream.fileno())
            self.state["dataBackup"] = {"path": str(target), "sha256": backup["sha256"]}; self.save()
        backup = self.state["dataBackup"]
        require(Path(backup["path"]).is_file() and digest(Path(backup["path"]).read_bytes()) == backup["sha256"], "SAVED_API_DATA_BACKUP_CHANGED")

    def promote(self):
        for role in ("api", "ui"):
            old, candidate = self.old[role]["Id"], self.state["objects"][role]
            desired, backup = "eal-" + role, "eal-" + role + "-before-v2-" + self.owner[:16]
            if self.engine.inspect(old)["Name"].lstrip("/") != backup:
                self.engine.call("POST", "/containers/" + old + "/rename?name=" + backup)
            if self.engine.inspect(candidate)["Name"].lstrip("/") != desired:
                occupied = self.engine.inspect(desired, missing=True)
                require(occupied is None or occupied["Id"] == candidate, "CANONICAL_CONTAINER_NAME_OCCUPIED")
                self.engine.call("POST", "/containers/" + candidate + "/rename?name=" + desired)
        self.start(self.state["objects"]["api"])
        self.wait_http("http://127.0.0.1:8000/health", 120)
        self.verify_logins()
        # Query through the actual new API's mounted CLI, not a mocked server.
        code = 'import json;from app.clients.fabric import fabric_client\nvalue=fabric_client.query("GetPatientTimeline",[' + json.dumps(self.report["enrollment"]["patients"][0]) + ']);json.loads(value or "null");print("LEDGER_QUERY=PASS")'
        require(self.exec("new-api-ledger-query", self.state["objects"]["api"], code) == "LEDGER_QUERY=PASS", "NEW_API_LEDGER_QUERY_FAILED")
        rejection = self.worker(PEERS[0][0], "query", ["RevokeConsentAndCreateReceipt", "activation-readonly-control", self.report["enrollment"]["patients"][0], "0", self.settings["PROFILE_VERSION"]])
        require(rejection["code"] != 0 and "actor signature required: use SubmitSignedRequest" in rejection["stderr"], "UNSIGNED_CONTRACT_CONTROL_FAILED")
        self.start(self.state["objects"]["ui"])
        self.wait_http("http://127.0.0.1:3000/login", 120, json_body=False)
        self.wait_http("http://127.0.0.1:3000/backend/health", 30)
        for role in ("api", "ui"):
            self.engine.call("POST", "/containers/" + self.state["objects"][role] + "/update",
                {"RestartPolicy": self.old[role]["HostConfig"]["RestartPolicy"]})
        self.state["activated"] = True; self.save()

    @staticmethod
    def wait_http(url, timeout, json_body=True):
        deadline = time.monotonic() + timeout
        last = time.monotonic()
        while True:
            try:
                with urlopen(url, timeout=3) as response:
                    raw = response.read(2 * 1024**2)
                    require(response.status == 200, "HTTP_READINESS_STATUS")
                    if json_body: require(json.loads(raw).get("status") == "ok", "HTTP_HEALTH_RESPONSE")
                    return
            except (OSError, ValueError, PreparationError):
                require(time.monotonic() < deadline, "APPLICATION_READINESS_TIMEOUT")
                if time.monotonic() - last > 30:
                    print("RUNNING=application-readiness", flush=True); last = time.monotonic()
                time.sleep(1)

    def verify_logins(self):
        registry = json.loads((Path(self.report["enrollment"]["identityDirectory"]) / "actors.json").read_text())
        actors = {row["actorId"]: row for row in registry["actors"]}
        credentials = json.loads((self.private / "credentials.json").read_text())
        require(len(credentials) == len(actors), "CREDENTIAL_COUNT_MISMATCH")
        for row in credentials:
            body = json.dumps({"username": row["username"], "password": row["password"]}).encode()
            try:
                request = Request("http://127.0.0.1:8000/auth/login", body, {"Content-Type": "application/json"})
                with urlopen(request, timeout=10) as response: result = json.loads(response.read(1024**2))
                user = result["user"]; expected = actors[row["actorId"]]
                require(all(user.get(key) == expected[key] for key in ("actorId", "role", "organization", "patients", "publicKeySPKI")), "LOGIN_ENROLLMENT_MISMATCH")
                token = result["token"]
                with urlopen(Request("http://127.0.0.1:8000/auth/me", headers={"Authorization": "Bearer " + token}), timeout=10) as response:
                    require(json.loads(response.read())["user"] == user, "SESSION_ENROLLMENT_MISMATCH")
                if user["role"] == "ConsentManager":
                    try:
                        urlopen(Request("http://127.0.0.1:8000/consent", b"{}", {"Content-Type": "application/json", "Authorization": "Bearer " + token}), timeout=10)
                        raise PreparationError("UNSIGNED_API_BODY_ACCEPTED")
                    except HTTPError as error:
                        require(error.code == 422, "UNSIGNED_API_SCHEMA_CONTROL_FAILED")
            except (HTTPError, URLError, KeyError, ValueError) as error:
                raise PreparationError("LOGIN_OR_SESSION_CHECK_FAILED") from error
        self.state["loginCount"] = len(credentials); self.save()

    def run(self):
        print("PHASE=VERIFY_AND_PREPARE_RUNTIME", flush=True)
        self.prepare_containers()
        values = self.definitions()
        require(all(definition_matches(v, 10) or definition_matches(v, 11) for v in values.values()), "UNEXPECTED_INITIAL_DEFINITION")
        if self.state.get("commitIntent") or any(definition_matches(v, 11) for v in values.values()):
            require(self.state.get("commitIntent"), "UNRECORDED_TARGET_DEFINITION_REQUIRES_REVIEW")
            self.wait_definitions(11)
            self.install_and_approve(submit=False)
        else:
            print("PHASE=INSTALL_AND_APPROVE", flush=True)
            self.install_and_approve()
        print("PHASE=MAINTENANCE_AND_PRIVATE_BACKUP", flush=True)
        self.maintenance()
        print("PHASE=COMMIT_SEQUENCE_11", flush=True)
        self.commit_once()
        print("PHASE=START_AND_VERIFY_API_UI", flush=True)
        self.promote()
        self.stop(self.operator)
        return {"definition": "1.11", "sequence": 11, "peersVerified": len(PEERS), "loginCount": self.state["loginCount"],
                "apiLedgerQuery": "PASS", "unsignedContractRejection": "PASS", "uiAndProxyHealth": "PASS"}


def validate_prepared(report, report_hash):
    require(report["schema"] == "EAL_V2_ACTIVATION_PREPARATION_V1" and report["result"] == "PREPARED", "PREPARED_REPORT_REQUIRED")
    require(report["source"]["commit"] == SOURCE_COMMIT and all(v == "PASS" for v in report["checks"].values()), "PREPARATION_CHECKS_INCOMPLETE")
    require(report["chaincodePackage"]["version"] == "1.11" and report["chaincodePackage"]["sequence"] == 11, "WRONG_TARGET_DEFINITION")
    state = Path(report["privateStateDirectory"]).resolve()
    require(state.is_dir() and state.stat().st_mode & 0o077 == 0, "PROTECTED_PREPARATION_DIRECTORY_REQUIRED")
    saved = state / "prepared-report.json"
    require(json.loads(saved.read_text()) == report, "PRIVATE_PREPARATION_REPORT_MISMATCH")
    canonical = json.dumps(report["source"]["files"], sort_keys=True, separators=(",", ":")).encode()
    require(digest(canonical) == report["source"]["sourceSHA256"], "SOURCE_MANIFEST_DIGEST_MISMATCH")
    for row in report["source"]["files"]:
        relative = Path(row["path"])
        require(not relative.is_absolute() and ".." not in relative.parts, "UNSAFE_SOURCE_MANIFEST_PATH")
        file = state / "source" / relative
        require(file.is_file() and not file.is_symlink() and digest(file.read_bytes()) == row["sha256"], "PREPARED_SOURCE_CHANGED")
    package = Path(report["chaincodePackage"]["path"])
    require(package.resolve().is_relative_to(state), "PACKAGE_OUTSIDE_PREPARATION")
    require(report["chaincodePackage"]["packageId"] == report["chaincodePackage"]["label"] + ":" + digest(package.read_bytes()), "PREPARED_PACKAGE_CHANGED")
    verify_packaged_registry(package, report["chaincodePackage"]["label"], (state / "source" / CHAINCODE / "actor_registry_policy.go").read_bytes())
    identity = Path(report["enrollment"]["identityDirectory"])
    repo = identity.parents[3]
    verified = verify_enrollment(repo, state.parent, report["enrollment"]["registrySHA256"])
    require(verified == report["enrollment"], "ENROLLMENT_CHANGED_AFTER_PREPARATION")
    by_name = {c["name"]: c for c in report["containers"]}
    for role, port in (("api", "8000"), ("ui", "3000")):
        bindings = by_name["eal-" + role]["ports"].get(port + "/tcp", [])
        require(any(b["HostPort"] == port and b["HostIp"] in ("", "0.0.0.0", "127.0.0.1") for b in bindings), "REVIEWED_LOCAL_HTTP_PORT_REQUIRED")
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--report-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(digest(args.report.read_bytes()) == args.report_sha256, "REVIEWED_REPORT_DIGEST_MISMATCH")
    report = json.loads(args.report.read_text())
    directory = validate_prepared(report, args.report_sha256) / "activation"
    directory.mkdir(mode=0o700, exist_ok=True)
    require(not args.output.exists(), "OUTPUT_REPORT_ALREADY_EXISTS")
    with (directory / "activation.lock").open("w") as lock:
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error: raise PreparationError("ANOTHER_ACTIVATION_IS_RUNNING") from error
        calls = Calls(directory / "logs")
        endpoint = os.environ.get("DOCKER_HOST") or json.loads(calls.run("docker-context", ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}} "]))
        engine = Engine(endpoint)
        summary = {"schema": "EAL_V2_ACTIVATION_V1", "preparationSHA256": args.report_sha256,
            "capturedAt": datetime.now(timezone.utc).isoformat(), "result": "INCOMPLETE", "newBusinessTransactions": 0,
            "registrySHA256": report["enrollment"]["registrySHA256"], "packageId": report["chaincodePackage"]["packageId"],
            "images": report["images"], "privateStateDirectory": str(directory)}
        activation = Activation(report, args.report_sha256, engine, calls, directory / "journal.json")
        try:
            old_expected = {c["name"]: c for c in report["containers"]}
            for name in [*INFRA, *(p[0] for p in PEERS)]:
                actual = engine.inspect(name)
                require(actual["Id"] == old_expected[name]["id"] and actual["Image"] == old_expected[name]["image"]
                        and actual["State"]["Running"], "INFRASTRUCTURE_CHANGED_OR_STOPPED:" + name)
            for old in activation.originals:
                actual = engine.inspect(old["Id"])
                verify_original_container(old, actual, activation.state.get("maintenanceStarted"))
            # Genuine running UI benchmark collectors must finish before maintenance.
            processes = calls.run("active-collector-check", ["ps", "-eo", "args="])
            require(not any(re.search(r"^\s*(?:\S*/)?node\s+.*(?:run-ui-workflow-collection|benchmark)", line) for line in processes.splitlines()), "ANOTHER_COLLECTOR_IS_RUNNING")
            summary.update(activation.run())
            summary["result"] = "ACTIVATED"
        except BaseException as error:
            summary["error"] = str(error) if isinstance(error, PreparationError) else type(error).__name__
            raise
        finally:
            summary["commitIntentRecorded"] = bool(activation.state.get("commitIntent"))
            summary["definitionConfirmed"] = bool(activation.state.get("definitionConfirmed"))
            summary["maintenanceStarted"] = bool(activation.state.get("maintenanceStarted"))
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("x") as stream: json.dump(summary, stream, indent=2)
            print("REPORT=" + str(args.output), flush=True)
            print("ACTIVATION=" + summary["result"], flush=True)
        print("CHAINCODE=1.11|SEQUENCE=11|PEERS=7")
        print("API_AND_UI=PASS|LOGINS=" + str(summary["loginCount"]))
        print("NEW_BUSINESS_TRANSACTIONS=0")
        print("NEXT_ACTION=BOUNDED_SIGNED_WORKFLOW_ACCEPTANCE")
    return 0


if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as error:
        print("ERROR=" + (str(error) if isinstance(error, PreparationError) else type(error).__name__), flush=True)
        sys.exit(1)
