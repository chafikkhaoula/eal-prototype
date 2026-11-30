#!/usr/bin/env python3
"""Refresh the inspected preparation with the WAL fix, then activate matching artifacts."""
import argparse
import copy
from datetime import datetime, timezone
import fcntl
import json
from pathlib import Path
import subprocess
import sys

try:
    import prepare_activation_v2 as preparation
    import activate_prepared_v2 as activation
except ModuleNotFoundError:
    from scripts.security import prepare_activation_v2 as preparation
    from scripts.security import activate_prepared_v2 as activation

OLD_SOURCE = "49105728a7303d263b44797365973678c6d15430"


def compare_baseline(previous, current):
    preparation.require(current["result"] == "PREPARED" and current["source"]["commit"] == preparation.SOURCE_COMMIT
        and current.get("apiTestCount", 0) >= 62, "FIXED_PREPARATION_REQUIRED")
    for key in ("enrollment", "composeProject", "currentDefinition", "deployment"):
        preparation.require(previous[key] == current[key], "REVIEWED_BASELINE_CHANGED:" + key)
    def containers(report):
        values = {}
        for row in report["containers"]:
            value = copy.deepcopy(row)
            # Docker inspection can enumerate the same effective mounts in a
            # different order after a daemon restart. Compare every field and
            # preserve duplicates; only the enumeration order is immaterial.
            value["mounts"] = sorted(value["mounts"],
                key=lambda mount: json.dumps(mount, sort_keys=True, separators=(",", ":")))
            for endpoint in value["networks"].values(): endpoint.pop("ip", None)
            values[value["name"]] = value
        return values
    preparation.require(containers(previous) == containers(current), "REVIEWED_CONTAINERS_OR_VOLUMES_CHANGED")


def read_reviewed_preparation(path, expected_sha256, previous, private):
    raw = path.read_bytes()
    preparation.require(preparation.digest(raw) == expected_sha256, "REVIEWED_FIXED_REPORT_DIGEST_MISMATCH")
    current = json.loads(raw)
    compare_baseline(previous, current)
    preparation.require(Path(current["privateStateDirectory"]).resolve().parent == private.resolve(),
                        "FIXED_PREPARATION_PRIVATE_DIRECTORY_CHANGED")
    # Reusing a completed build does not waive frozen-source, package, compiled
    # roster or enrollment checks. Activation rechecks these before maintenance.
    activation.validate_prepared(current, expected_sha256)
    return current


def switch_reviewed_source(repo, calls):
    head = calls.run("review-worktree-head", ["git", "-C", str(repo), "rev-parse", "HEAD"])
    preparation.require(head in (OLD_SOURCE, preparation.SOURCE_COMMIT), "UNEXPECTED_REVIEW_WORKTREE_HEAD")
    changed = calls.run("review-worktree-changes", ["git", "-C", str(repo), "diff", "--name-only", "HEAD", "--"])
    preparation.require(set(changed.splitlines()) <= {preparation.REGISTRY_POLICY}, "UNREVIEWED_WORKTREE_CHANGES")
    policy = repo / preparation.REGISTRY_POLICY
    enrolled = policy.read_bytes()
    if head != preparation.SOURCE_COMMIT:
        old = calls.run("old-registry-blob", ["git", "-C", str(repo), "rev-parse", OLD_SOURCE + ":" + preparation.REGISTRY_POLICY])
        new = calls.run("new-registry-blob", ["git", "-C", str(repo), "rev-parse", preparation.SOURCE_COMMIT + ":" + preparation.REGISTRY_POLICY])
        preparation.require(old == new, "REGISTRY_TEMPLATE_CHANGED")
        # The template is identical in both commits. Normal git switch carries
        # the local enrolled constant; no force/reset/stash or identity rewrite.
        calls.run("switch-reviewed-source", ["git", "-C", str(repo), "switch", "--detach", preparation.SOURCE_COMMIT])
    preparation.require(policy.read_bytes() == enrolled, "ENROLLED_PUBLIC_POLICY_CHANGED")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-report", type=Path, required=True)
    parser.add_argument("--previous-sha256", required=True)
    parser.add_argument("--prepared-report", type=Path,
                        help="Reuse a reviewed fixed PREPARED report without rebuilding")
    parser.add_argument("--prepared-sha256", help="Reviewed SHA-256 of --prepared-report")
    args = parser.parse_args()
    if (args.prepared_report is None) != (args.prepared_sha256 is None):
        parser.error("--prepared-report and --prepared-sha256 must be provided together")
    preparation.require(preparation.digest(args.previous_report.read_bytes()) == args.previous_sha256, "REVIEWED_REPORT_DIGEST_MISMATCH")
    previous = json.loads(args.previous_report.read_text())
    preparation.require(previous["schema"] == "EAL_V2_ACTIVATION_PREPARATION_V1"
        and previous["result"] == "PREPARED" and previous["source"]["commit"] == OLD_SOURCE, "ORIGINAL_INSPECTED_PREPARATION_REQUIRED")
    private = Path(previous["privateStateDirectory"]).parent
    repo = Path(previous["enrollment"]["identityDirectory"]).parents[3]
    preparation.require(preparation.verify_enrollment(repo, private, previous["enrollment"]["registrySHA256"]) == previous["enrollment"], "ENROLLMENT_CHANGED")
    directory = private / ("refresh-activation-" + preparation.SOURCE_COMMIT[:12])
    directory.mkdir(mode=0o700, exist_ok=True)
    with (directory / "refresh.lock").open("w") as lock:
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error: raise preparation.PreparationError("ANOTHER_REFRESH_IS_RUNNING") from error
        calls = activation.Calls(directory / "logs")
        switch_reviewed_source(repo, calls)
        state_file = directory / "refresh-journal.json"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        if state_file.exists():
            state = json.loads(state_file.read_text())
            preparation.require(state["previousSHA256"] == args.previous_sha256, "REFRESH_JOURNAL_MISMATCH")
            report_path = Path(state["reportPath"])
            if args.prepared_report is not None:
                preparation.require(args.prepared_report.resolve() == report_path.resolve()
                    and args.prepared_sha256 == state["reportSHA256"], "REFRESH_JOURNAL_PREPARATION_CONFLICT")
            current = read_reviewed_preparation(report_path, state["reportSHA256"], previous, private)
        else:
            if args.prepared_report is not None:
                report_path = args.prepared_report.resolve()
                print("PHASE=REUSE_REVIEWED_FIXED_ARTIFACTS", flush=True)
                current = read_reviewed_preparation(report_path, args.prepared_sha256, previous, private)
            else:
                report_path = args.previous_report.parent / ("EAL_v2_preparation_fixed_" + stamp + ".json")
                print("PHASE=REFRESH_FIXED_ARTIFACTS", flush=True)
                current = preparation.prepare(repo, private, previous["enrollment"]["registrySHA256"], report_path)
            compare_baseline(previous, current)
            state = {"previousSHA256": args.previous_sha256, "reportPath": str(report_path),
                     "reportSHA256": args.prepared_sha256 if args.prepared_report is not None
                         else preparation.digest(report_path.read_bytes())}
            activation.atomic_json(state_file, state)
        compare_baseline(previous, current)
        print("REVIEWED_DEPLOYMENT_BASELINE=UNCHANGED", flush=True)
        print("FIXED_PREPARATION_REPORT=" + str(report_path), flush=True)
        output = args.previous_report.parent / ("EAL_v2_activation_" + stamp + ".json")
        # Activation performs its own full artifact/configuration verification and
        # persistent lifecycle reconciliation. Console progress remains visible.
        return subprocess.call([sys.executable, str(Path(__file__).with_name("activate_prepared_v2.py")),
            "--report", str(report_path), "--report-sha256", state["reportSHA256"], "--output", str(output)])


if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as error:
        print("ERROR=" + (str(error) if isinstance(error, preparation.PreparationError) else type(error).__name__), flush=True)
        sys.exit(1)
