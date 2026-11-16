#!/usr/bin/env python3
"""Audit existing EAL full-round archives only; no API, Docker or ledger calls.

Reuses the retained, SHA256-pinned independent reviewer. Source dependencies
come from existing immutable Git objects. Pinned SQLite is loaded only in a
child process and checks its actual mapped library before replay.
"""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import redirect_stdout
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import zipfile

COMMIT = "aad7addc217ff8b14951d7374e77288a05360163"
CAPSULE = "EAL_Matched_Full_Review_20261115.zip"
CAPSULE_SHA = "d81a54b31d5ef63a14ece16ddadd310601b8cee0d3f98f908feb34429a9be8cb"
SQLITE_ZIP = "EAL_SQLite_3_54_1_linux_amd64_20261115.zip"
LIBRARY_SHA = "1655dfc0c58af6576b1d7deb0df5766f60cc5ab5b7cb793e4c222a2dae9ff035"
SUMMARY = "EAL_matched_full_summary_20261115T194708290260Z.zip"
ARCHIVES = {
    1: ("EAL_matched_full_round1_20261115T194708290260Z.zip", "2f01c55604334f33a033be5262c0dbfbcadd441fcfd9e14b8445d168f9a57665"),
    2: ("EAL_matched_full_round2_20261115T201657103216Z.zip", "f0948f4e53d05ba97f2024dfd3257f8a6cfa612576a565a6f24e2a13e1ad49b2"),
    3: ("EAL_matched_full_round3_20261115T204645235324Z.zip", "b06dd11ec81483088e3e552fc08820279fe448c01a6202fbf573ca02c8709226"),
    4: ("EAL_matched_full_round4_20261115T211251711073Z.zip", "baf8d255706d0c55071fde10fe00fa22c7f248a56fe0538b2cffead96a03f9ba"),
    5: ("EAL_matched_full_round5_20261115T213919201140Z.zip", "036788fb57aa17e5f933881a47722489bd6ffbc7b6168a7b259f815c7ee11588"),
}

def need(condition, code):
    if not condition:
        raise RuntimeError(code)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def safe_zip(path, maximum):
    z = zipfile.ZipFile(path)
    items = z.infolist()
    names = [i.filename for i in items]
    need(len(names) == len(set(names)), "DUPLICATE_ZIP_NAMES")
    need(sum(i.file_size for i in items) <= maximum, "ZIP_SIZE_BOUND")
    need(all(not PurePosixPath(n).is_absolute() and ".." not in PurePosixPath(n).parts
             and "\\" not in n and not i.flag_bits & 1
             for n, i in zip(names, items)), "UNSAFE_ZIP_MEMBER")
    return z

def locate(downloads, name, expected=None):
    direct = downloads / name
    candidates = [direct] if direct.is_file() else sorted(downloads.rglob(name))
    if not candidates:
        # Browsers may add a suffix to a second download.
        candidates = sorted(downloads.glob(Path(name).stem + "*.zip"))
    for path in candidates:
        if path.is_file() and (expected is None or sha(path.read_bytes()) == expected):
            return path
    raise RuntimeError("MISSING_OR_CHANGED_DOWNLOAD:" + name)

def materialize_blob(repo, entry, destination):
    raw = subprocess.check_output(
        ["git", "-C", str(repo), "cat-file", "blob", entry["sha"]],
        stderr=subprocess.STDOUT, timeout=30)
    need(git_blob(raw) == entry["sha"], "SOURCE_BLOB_CHANGED:" + entry["path"])
    parts = PurePosixPath(entry["path"]).parts
    need(parts and ".." not in parts and not Path(entry["path"]).is_absolute(), "SOURCE_PATH")
    path = destination.joinpath(*parts)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)

def child(stage):
    config = json.loads((stage / "CONFIG.json").read_text())
    source, native, output = (stage / n for n in ("trusted-source", "frozen-api", "results"))
    output.mkdir()
    # The copied module and metadata were authenticated by the enclosing capsule
    # digest before this process was launched. Uploaded round code is never run.
    spec = importlib.util.spec_from_file_location("eal_received_reviewer", stage / "review_full.py")
    reviewer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reviewer)
    need(reviewer.COMMIT == COMMIT and reviewer.LIBRARY == LIBRARY_SHA, "REVIEWER_ANCHORS")
    reviewer.ARCHIVES = ARCHIVES
    args = SimpleNamespace(repo=source, native_source=native,
        native_metadata=stage / "TRUSTED_FROZEN_API_BLOBS.json",
        upload_dir=stage / "original", output=output)
    audit = reviewer.Review(args)
    summary = reviewer.Archive(stage / "original" / SUMMARY)
    try:
        campaign = reviewer.review_summary(summary)
        for repeat, (name, checksum) in ARCHIVES.items():
            audit.round(repeat, stage / "original" / name, checksum, campaign)
        for repeat in range(1, 5):
            need(audit.histories[repeat]["final"] == audit.histories[repeat + 1]["before"],
                 "CROSS_ROUND_HISTORY_CHAIN:" + str(repeat))
        measured = [r for r in audit.attempts if not r["warmup"]]
        warmups = [r for r in audit.attempts if r["warmup"]]
        pairs = {r["receiptId"] for r in audit.attempts if r["backend"] == "fabric"}
        need(len(measured) == 9000 and len(warmups) == 480 and len(pairs) == 4740,
             "COMPLETE_FIVE_ROUND_RAW_COUNTS")
        need(Counter(r["backend"] for r in measured) == {"fabric": 4500, "sql": 4500},
             "MEASURED_COUNTS_PER_BACKEND")
        need(Counter(r["backend"] for r in warmups) == {"fabric": 240, "sql": 240},
             "WARMUP_COUNTS_PER_BACKEND")
        need(len(audit.metrics) == 90, "NINETY_RECOMPUTED_CONDITIONS")
        # Legacy finish checks all final signatures/nonces and performs the
        # pinned recorded-time SQL replay, then writes the observation CSVs.
        # Its old partial-coverage labels are not exposed as a final result.
        with redirect_stdout(io.StringIO()):
            result = audit.finish(campaign, summary)
        need(len(audit.signatures) == 5003, "FINAL_SIGNED_HISTORY_COUNT")
        result.update(schema="EAL_MATCHED_FULL_RAW_REVIEW_V2",
            result="PASS_ALL_FIVE_RAW_ROUNDS", providedRawRounds=list(ARCHIVES),
            missingRawRounds=[], actualReviewedMeasuredAttempts=len(measured),
            actualReviewedWarmupAttempts=len(warmups),
            actualReviewedUniquePairedAccessIntents=len(pairs),
            nextAction="REVIEW_REPORT_AND_UPDATE_MANUSCRIPT_NO_NEW_BENCHMARK",
            reviewedAtUTC=datetime.now(timezone.utc).isoformat(),
            execution={"reviewExecutedBy": "Operator local WSL process using a separate reviewer implementation",
                "driverSHA256": sha(Path(__file__).read_bytes()),
                "originalReviewerCapsuleSHA256": CAPSULE_SHA,
                "inputArchives": config["archives"],
                "newFabricTransactions": 0, "newHTTPRequests": 0,
                "newPerformanceSamples": 0},
            crossRoundHistoryChain="PASS_ALL_FOUR_ADJACENT_BOUNDARIES")
        result["summaryArchive"]["rawTimingValidatedRounds"] = list(ARCHIVES)
        result["recordedHistoryReplay"]["meaning"] = (
            "Separate recorded-time compatibility replay of supplied history; "
            "no HTTP observations, new latency samples or Fabric transactions")
        result["scope"] = (
            "Raw HTTP/timing, actor signatures, policy/target bindings, exports "
            "and SQL snapshots under supplied anchors. The performance archives "
            "do not authenticate native block order, endorsements, complete MSP "
            "history, institutional independence or protected content release.")
        result["acrossRoundSummaries"] = campaign["acrossRoundSummaries"]
        temporary = output / "RAW_REVIEW.json.new"
        temporary.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
        temporary.replace(output / "RAW_REVIEW.json")
        print("FULL_RAW_REVIEW=PASS|ROUNDS=1,2,3,4,5", flush=True)
        print("MEASURED=9000|WARMUPS=480|RECOMPUTED_CONDITIONS=90", flush=True)
        print("FINAL_HISTORY_REPLAY=PASS|RECEIPTS=5004|POLICY_VERSIONS=75", flush=True)
        print("NEW_FABRIC_TRANSACTIONS=0|NEW_HTTP_REQUESTS=0", flush=True)
    finally:
        summary.zip.close()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.home() / "projects/eal-prototype")
    parser.add_argument("--downloads", type=Path, default=Path("/mnt/c/Users/khcha/Downloads"))
    parser.add_argument("--stage", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.stage:
        child(args.stage.resolve())
        return
    need(platform.system() == "Linux" and platform.machine().lower() in ("x86_64", "amd64"),
         "LINUX_AMD64_REQUIRED")
    repo, downloads = args.repo.resolve(), args.downloads.resolve()
    capsule = locate(downloads, CAPSULE, CAPSULE_SHA)
    sqlite_zip = locate(downloads, SQLITE_ZIP)
    inputs = {n: locate(downloads, name, checksum) for n, (name, checksum) in ARCHIVES.items() if n < 4}
    need(repo.is_dir(), "REPOSITORY_NOT_FOUND")
    runs = Path.home() / "eal-experiment-runs"
    runs.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix="full-raw-review-", dir=runs))
    stage.chmod(0o700)
    print("REVIEW_DIR=" + str(stage), flush=True)
    original = stage / "original"
    original.mkdir()
    with safe_zip(capsule, 80 * 1024**2) as z:
        for name in ("review_full.py", "TRUSTED_GITHUB_BLOBS.json", "TRUSTED_FROZEN_API_BLOBS.json"):
            (stage / name).write_bytes(z.read(name))
        for repeat in (4, 5):
            name, checksum = ARCHIVES[repeat]
            raw = z.read("original/" + name)
            need(sha(raw) == checksum, "CAPSULE_ORIGINAL_ARCHIVE_DIGEST")
            (original / name).write_bytes(raw)
        (original / SUMMARY).write_bytes(z.read("original/" + SUMMARY))
    for repeat, path in inputs.items():
        name, checksum = ARCHIVES[repeat]
        raw = path.read_bytes()
        need(sha(raw) == checksum, "ORIGINAL_ARCHIVE_CHANGED_WHILE_READING")
        (original / name).write_bytes(raw)
    operator_meta = json.loads((stage / "TRUSTED_GITHUB_BLOBS.json").read_text())
    frozen_meta = json.loads((stage / "TRUSTED_FROZEN_API_BLOBS.json").read_text())
    need(operator_meta["commit"] == COMMIT and len(operator_meta["entries"]) == 16
         and len(frozen_meta["native"]) == 6, "REVIEWED_SOURCE_METADATA")
    for entry in operator_meta["entries"]:
        materialize_blob(repo, entry, stage / "trusted-source")
    for entry in frozen_meta["native"]:
        materialize_blob(repo, entry, stage / "frozen-api")
    for directory in (stage / "trusted-source/scripts", stage / "trusted-source/scripts/experiments"):
        (directory / "__init__.py").write_text("")
    library = stage / "sqlite" / "libsqlite3.so.0"
    library.parent.mkdir()
    with safe_zip(sqlite_zip, 40 * 1024**2) as z:
        candidates = [i for i in z.infolist() if not i.is_dir() and ".so" in PurePosixPath(i.filename).name]
        libraries = [z.read(i) for i in candidates if sha(z.read(i)) == LIBRARY_SHA]
        need(bool(libraries), "PINNED_SQLITE_LIBRARY_NOT_FOUND_IN_ZIP")
        library.write_bytes(libraries[0])
    library.chmod(0o500)
    shutil.copyfile(Path(__file__), stage / "REVIEW_DRIVER.py")
    config = {"operatorCommit": COMMIT, "capsuleSHA256": CAPSULE_SHA,
        "sqliteLibrarySHA256": LIBRARY_SHA,
        "archives": [{"repeat": n, "filename": name, "sha256": checksum}
                     for n, (name, checksum) in ARCHIVES.items()]}
    (stage / "CONFIG.json").write_text(json.dumps(config, indent=2) + "\n")
    environment = os.environ.copy()
    need(not environment.get("LD_PRELOAD"), "EXISTING_LOADER_PRELOAD_REQUIRES_REVIEW")
    environment["LD_PRELOAD"] = str(library)
    environment["LD_LIBRARY_PATH"] = str(library.parent) + (
        ":" + environment["LD_LIBRARY_PATH"] if environment.get("LD_LIBRARY_PATH") else "")
    print("PREFLIGHT=PASS|ORIGINALS_AND_SOURCES_PINNED", flush=True)
    process = subprocess.Popen(
        [sys.executable, str(stage / "REVIEW_DRIVER.py"), "--stage", str(stage)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=environment)
    with (stage / "RUN.log").open("x") as log:
        for line in process.stdout:
            print(line, end="", flush=True)
            log.write(line)
            log.flush()
    code = process.wait()
    if code:
        (stage / "LOCAL_REVIEW_ERROR.json").write_text(json.dumps({
            "result": "INCOMPLETE", "exitCode": code,
            "newFabricTransactions": 0, "newHTTPRequests": 0,
            "nextAction": "Review RUN.log; do not rerun the benchmark"}, indent=2) + "\n")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = downloads / ("EAL_full_raw_review_" + stamp + ".zip")
    folders = ("results", "trusted-source", "frozen-api")
    files = [p for p in stage.iterdir() if p.is_file()]
    for name in folders:
        files.extend(p for p in (stage / name).rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    manifest = stage / "MANIFEST.sha256"
    manifest.write_text("".join(sha(p.read_bytes()) + "  " + p.relative_to(stage).as_posix() + "\n"
                                for p in sorted(files)))
    files.append(manifest)
    with zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(files):
            z.write(path, path.relative_to(stage).as_posix())
    print("ZIP_READY=" + str(output), flush=True)
    print("ZIP_SHA256=" + sha(output.read_bytes()), flush=True)
    print("SIZE_MB=" + format(output.stat().st_size / 1024**2, ".2f"), flush=True)
    need(code == 0, "REVIEW_INCOMPLETE_SEND_THE_DIAGNOSTIC_ZIP")

if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("ERROR=" + type(error).__name__ + ":" + str(error), file=sys.stderr)
        sys.exit(1)
