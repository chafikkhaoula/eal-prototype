#!/usr/bin/env python3
"""Prepare matching API and Fabric enrollment files for a synthetic demo."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets

ROSTER = {
    "clinician1": ("Clinician", "org-A"),
    "consent1": ("ConsentManager", "org-A"),
    "requester1": ("Requester", "org-A"),
    "requester2": ("Requester", "org-B"),
    "auditor1": ("Auditor", "org-A"),
    "admin1": ("Admin", "org-A"),
}
DEMO_PATIENT = re.compile(r"(?:eal-v2-[0-9a-f]{16}|eal-demo-patient-[0-9a-f]{32})")
ACTOR_FIELDS = {"actorId", "role", "organization", "publicKeySPKI", "patients", "enabled"}


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field in the actor registry")
    return result


def prepare(actors_path: Path, output_dir: Path, count: int) -> str:
    if not 1 <= count <= 100:
        raise ValueError("Select between 1 and 100 new IDs")
    registry = json.loads(actors_path.read_bytes(), object_pairs_hook=unique_object)
    if (not isinstance(registry, dict) or set(registry) != {"schema", "actors"}
            or registry["schema"] != "EAL_ACTOR_REGISTRY_V1"
            or not isinstance(registry["actors"], list)):
        raise ValueError("Expected the EAL v2 public actor registry")
    actors = registry["actors"]
    existing = set()
    seen = set()
    for actor in actors:
        if not isinstance(actor, dict) or set(actor) != ACTOR_FIELDS:
            raise ValueError("Unknown actor fields; cannot prepare a synthetic demo")
        actor_id = actor["actorId"]
        if (not isinstance(actor_id, str) or actor_id in seen
                or ROSTER.get(actor_id) != (actor["role"], actor["organization"])
                or actor["enabled"] is not True
                or not isinstance(actor["publicKeySPKI"], str) or not actor["publicKeySPKI"]):
            raise ValueError("Expected the six active accounts from provision_identity.py --demo")
        seen.add(actor_id)
        patients = actor["patients"]
        if (not isinstance(patients, list) or not patients
                or any(not isinstance(p, str) or not DEMO_PATIENT.fullmatch(p) for p in patients)):
            raise ValueError("Expected only existing synthetic demo IDs")
        existing.update(patients)
    if seen != set(ROSTER):
        raise ValueError("The six synthetic demo accounts are required")

    generated = set()
    while len(generated) < count:
        new_id = "eal-demo-patient-" + secrets.token_hex(16)
        if new_id not in existing:
            generated.add(new_id)
    for actor in actors:
        actor["patients"].extend(sorted(generated))

    raw = json.dumps(registry, separators=(",", ":"), ensure_ascii=True)
    digest = sha256(raw.encode()).hexdigest()
    output_dir.mkdir(exist_ok=False, mode=0o700)
    (output_dir / "actors.json").write_bytes(raw.encode())
    (output_dir / "actor_registry_policy.go").write_text(
        "package main\n\n// Public synthetic demo enrollment.\n"
        "const trustedActorsJSON = " + json.dumps(raw) + "\n",
        encoding="utf-8",
    )
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--actors", type=Path, required=True, help="Existing public demo actors.json")
    parser.add_argument("--output-dir", type=Path, required=True, help="New directory; existing files will not be replaced")
    parser.add_argument("--count", type=int, default=24)
    args = parser.parse_args()
    try:
        digest = prepare(args.actors, args.output_dir, args.count)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"DEMO_POOL_NOT_PREPARED: {exc}\n")
    print(f"DEMO_POOL_PREPARED={args.count}\nREGISTRY_SHA256={digest}\nOUTPUT={args.output_dir}")


if __name__ == "__main__":
    main()
