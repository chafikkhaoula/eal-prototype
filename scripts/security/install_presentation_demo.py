#!/usr/bin/env python3
"""Update only the already prepared loopback EAL demonstration."""
import argparse
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time
from urllib.request import ProxyHandler, build_opener

from create_activation_link import activation_url

SERVICES = {"api", "ui", "orderer", "peer", "fhir", "fhir-db", "ipfs"}
VOLUMES = {"orderer-data", "peer-data", "api-data", "fhir-data", "ipfs-data"}
UPDATED = ("ipfs", "api", "ui")
REQUIRED = ("orderer", "peer", "fhir-db", "fhir")
PORTS = {"ui": ["127.0.0.1:3100:3000"], "ipfs": ["127.0.0.1:8181:8080"]}
URL = "http://127.0.0.1:3100"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def candidate(original, stage, project, revision):
    require(set(original) <= {"services", "volumes"}, "Unexpected Compose configuration")
    services = original["services"]
    require(set(services) == SERVICES, "Unexpected demo services")
    require(original.get("volumes") == dict.fromkeys(VOLUMES, {}), "Unexpected demo volumes")
    for name, service in services.items():
        require(service["image"] == f"eal-local-demo/{name}:{project}", "Unexpected demo image: " + name)
        require(service.get("ports", []) == PORTS.get(name, []), "Unexpected demo ports: " + name)
        require(not any(key in service for key in ("network_mode", "container_name", "build", "extends", "volumes_from")),
                "Unexpected service options: " + name)
    require(services["ipfs"].get("command") == ["daemon", "--offline", "--migrate=true"] and
            services["ipfs"].get("volumes") == ["ipfs-data:/data/ipfs"], "Unexpected demo IPFS configuration")
    api = services["api"]
    require(api["environment"].get("FABRIC_CHANNEL") == "ealgenerate" and
            api["environment"].get("EAL_DEMO_PATIENTS_ENABLED") == "true" and
            api["environment"].get("IPFS_API_URL") == "http://ipfs:5001",
            "Expected the isolated synthetic-patient demo")
    require("api-data:/app/data" in api["volumes"] and
            str(stage / "isolated-demo/identity") + ":/app/data/identity:ro" in api["volumes"],
            "Unexpected demo API storage")
    result = copy.deepcopy(original)
    result["services"]["ipfs"].pop("ports")
    result["services"]["api"]["environment"]["EAL_CONTROLLED_CONTENT_ENABLED"] = "true"
    for name in ("api", "ui"):
        result["services"][name]["image"] += "-presentation-" + revision[:12]
    return result


def run(args, timeout=60, capture=False):
    return subprocess.run(args, text=True, check=True, timeout=timeout, capture_output=capture)


def compose(project, config):
    return ["docker", "compose", "--project-name", project, "--file", str(config)]


def write_private(path, value):
    fd, temp = tempfile.mkstemp(prefix=".presentation-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(value)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def wait_for_web(presentation):
    opener = build_opener(ProxyHandler({}))
    deadline = time.monotonic() + 240
    report_at = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            with opener.open(URL + "/backend/health", timeout=5) as response:
                healthy = json.load(response).get("status") == "ok"
            with opener.open(URL + "/login", timeout=5) as response:
                login = response.read(500_000)
                correct_ui = (b"<title>EAL Clinical Workspace</title>" in login) if presentation else (
                    b"<title>EAL Clinical Workspace</title>" not in login)
            if healthy and correct_ui:
                return
        except (OSError, ValueError):
            pass
        if time.monotonic() >= report_at:
            print("WAITING=demo-web-on-3100", flush=True)
            report_at = time.monotonic() + 15
        time.sleep(3)
    raise RuntimeError("Demo UI or API did not become ready on port 3100")


def existing_containers(command):
    for service in sorted(SERVICES):
        ids = run([*command, "ps", "--all", "--quiet", service], capture=True).stdout.splitlines()
        require(len(ids) == 1, "Expected one existing demo container for " + service)


def restart(command):
    run([*command, "up", "-d", "--no-deps", "--pull", "never", *UPDATED], timeout=180)


def make_setup_links(runtime, enrollment):
    """Prepare optional private browser links for the demo's signed actions."""
    identity = runtime / "identity"
    actors = {actor["actorId"]: actor for actor in json.loads((identity / "actors.json").read_text())["actors"]}
    users = json.loads((identity / "users.json").read_text())["users"]
    path = runtime / "browser-setup"
    path.mkdir(mode=0o700, exist_ok=True)
    require(path.resolve() == path and path.stat().st_mode & 0o077 == 0, "Browser setup folder must be private")
    count = 0
    for account in users:
        if not account["enabled"] or account["role"] not in {"Admin", "ConsentManager", "Requester"}:
            continue
        name = account["username"]
        actor = actors[account["actorId"]]
        require(actor["enabled"] and actor["role"] == account["role"], "Expected active demo enrollment")
        require(all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", key) for key in (name, actor["actorId"])),
                "Unrecognized demo account name")
        key_file = enrollment / (actor["actorId"] + ".eal-key.json")
        require(key_file.is_file() and key_file.stat().st_size < 65536, "Encrypted enrollment package missing for " + name)
        raw = key_file.read_text(encoding="utf-8")
        key = json.loads(raw)
        require(key["actorId"] == actor["actorId"] and key["publicKeySPKI"] == actor["publicKeySPKI"],
                "Enrollment package does not match the demo account " + name)
        write_private(path / (name + ".txt"), activation_url(URL, raw) + "\n")
        count += 1
    print(f"BROWSER_SETUP_LINKS={count}|DIR={path}", flush=True)


def apply(args):
    stage = args.stage.resolve(strict=True)
    project = "ealgenerate-" + hashlib.sha256(str(stage).encode()).hexdigest()[:12]
    runtime = stage / "isolated-demo"
    require(stage.name.startswith("eal-generate-id-") and runtime.resolve() == runtime and runtime.is_dir()
            and runtime.stat().st_mode & 0o077 == 0, "Missing private isolated demo runtime")
    original = runtime / "compose.json"
    require(original.is_file() and not original.is_symlink(), "Missing original demo configuration")
    source = args.source.resolve(strict=True)
    revision = args.revision
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "Pin the full source revision")
    require(run(["git", "-C", str(source), "rev-parse", "HEAD"], capture=True).stdout.strip() == revision,
            "Unexpected source revision")
    require(not run(["git", "-C", str(source), "status", "--porcelain"], capture=True).stdout.strip(),
            "The source worktree has local changes")
    updated = candidate(json.loads(original.read_text()), stage, project, revision)
    path = runtime / "compose.presentation.json"
    restore = [*compose(project, original), "up", "-d", "--no-deps", "--pull", "never", *UPDATED]
    print("DEMO_PROJECT=" + project, flush=True)
    print("RESTORE_COMMAND=" + shlex.join(restore), flush=True)
    if not args.apply:
        print("DEMO_PRESENTATION=PREVIEW_ONLY", flush=True)
        return

    with (runtime / "launch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        old = compose(project, original)
        new = compose(project, path)
        existing_containers(old)
        if args.enrollment:
            make_setup_links(runtime, args.enrollment.resolve(strict=True))
        for name in ("api", "ui"):
            folder = source / "services" / name
            require((folder / "Dockerfile").is_file(), "Dockerfile missing: " + name)
            print("BUILDING=" + name, flush=True)
            run(["docker", "build", "--tag", updated["services"][name]["image"],
                 "--label", "org.opencontainers.image.revision=" + revision, str(folder)], timeout=2400)
        write_private(path, json.dumps(updated, indent=2) + "\n")
        run([*new, "config", "--quiet"])
        # These are the existing dependencies of the demo, including after WSL has restarted.
        run([*old, "start", *REQUIRED], timeout=180)
        try:
            restart(new)
            wait_for_web(presentation=True)
            run([*new, "exec", "-T", "api", "python", "-c",
                 "from app.core.config import settings; "
                 "assert settings.FABRIC_CHANNEL == 'ealgenerate'; "
                 "assert settings.EAL_CONTROLLED_CONTENT_ENABLED is True"])
            cid = run([*new, "ps", "--quiet", "ipfs"], capture=True).stdout.strip()
            ports = run(["docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", cid],
                        capture=True).stdout
            require(not json.loads(ports), "The demo storage gateway still has a host port")
        except (Exception, KeyboardInterrupt):
            print("RESTORING_PREVIOUS_DEMO", flush=True)
            try:
                restart(old)
                wait_for_web(presentation=False)
                print("DEMO_PRESENTATION=RESTORED", flush=True)
            except (Exception, KeyboardInterrupt):
                print("DEMO_PRESENTATION=RESTORE_REQUIRED", flush=True)
            raise
        print("DEMO_PRESENTATION=READY", flush=True)
        print("OPEN=" + URL + "/login", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--enrollment", type=Path, help="Optional private directory of previously enrolled browser keys")
    args = parser.parse_args()
    try:
        apply(args)
    except (Exception, KeyboardInterrupt) as error:
        print("DEMO_PRESENTATION=INCOMPLETE", flush=True)
        print("ERROR=" + (str(error) or type(error).__name__), flush=True)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
