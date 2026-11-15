# Corrected SQL-only SQLite baseline

The completed pilot remains unchanged and continues to report its measured
SQLite 3.46.1 baseline. The operator subsequently inspected the stopped pilot
container's package database: `libsqlite3-0` was `3.46.1-7+deb13u2` on amd64.
The [Debian patch series for that exact source revision](https://sources.debian.org/patches/sqlite3/3.46.1-7%2Bdeb13u2/)
contains no WAL-reset correction. The upstream SQLite project documents the
[WAL-reset race and its fix](https://www.sqlite.org/wal.html#walresetbug), introduced
in 3.51.3 and selected backports. The pilot's snapshot integrity, receipt/export
agreement and replay checks passed; no corruption was observed. Preserve those
results as a pilot on the original library, without relabelling it as patched.

## Selected replacement

Use upstream SQLite **3.54.1** in a separately derived SQL reference image. The
API Python code, authentication, actor signature verifier and measured request
semantics remain the frozen deployed checkpoint. The canonical gateway/UI and
its SQLite outbox image are not changed by this research preparation.

The [official 3.54.1 release record](https://www.sqlite.org/releaselog/3_54_1.html)
supplies the expected source ID and SHA3-256 of `sqlite3.c`. The CI builder:

1. Downloads the fixed official amalgamation archive and checks its source
   SHA3-256 **before compilation**, plus source/header identities.
2. Builds a Linux/amd64 shared library with explicit, recorded compiler flags.
3. Launches a fresh Python process with the new library search path. It checks
   the actual loaded version, source ID, serialized-thread build option, mapped
   shared-library path and SHA-256. An unused file or a configured environment
   variable alone cannot satisfy the check.
4. Runs SQL transaction/security tests, concurrent TCP/HTTP tests and a
   recorded-time compatibility fixture on this library.
5. Builds the actual derived Docker image and tests SQL HTTP startup, signed
   access, receipt ownership/durability after restart, plus the runtime build
   proof endpoint. CI uses synthetic identities and no live Fabric connection.

The artifact contains `libsqlite3.so.0`, `BUILD.json` and `SHA256SUMS`. The caller
must pin the reviewed library SHA-256 from that successful CI build. No `apt`
upgrade, installation into the host, replacement of an existing image tag, or
alteration of the canonical gateway is required. Compile options and the new
library version are part of the full experiment's baseline definition; the old
pilot timing samples must not be pooled with a new-library run.

## Preparation on the operator's machine

`scripts/security/prepare_sqlite_baseline_v2.py` takes the pinned activation
report/hash, the reviewed binary directory/hash and the unchanged pilot ZIP.
It verifies the original deployment IDs/images, the exact base image tag/ID and
the existing read-only enrollment volume. It builds a **new** SQL-only image
using local assets with Docker build networking disabled.

A separate helper has networking disabled, mounts only a fresh database volume
and the enrollment identity volume read-only, and receives no authentication
secret, client private key or Fabric MSP key. It replays the 115-record pilot
seed and 138 captured signed access requests using **recorded timestamps** into
the new database. Common receipt projections, all 64 policy versions and all
252 consumed nonces must agree. The final database has 253 records and a
separate consistent backup.

This is an offline compatibility check. It creates **zero Fabric transactions,
zero HTTP business POSTs and zero performance samples**. Existing API/UI
container definitions, original evidence and volumes remain unchanged. They
need not be started or restarted for this image/compatibility preparation.
The helper stops after the check, while its separate database and image remain
available for review.

Successful output is `SQLITE_BASELINE=READY`, a new image ID and a public
`BASELINE.json` containing the pinned inputs, runtime build proof and actual
compatibility result. A completed unchanged preparation may be reused. Partial
or changed preparations stop for review instead of resetting their database.

## Next research gate

After this local compatibility result is reviewed, freeze the final matched
protocol against that exact SQL image ID: conditions and request counts,
balanced backend-first order, repeat schedule, warmups, state growth, resource
and WAL/checkpoint telemetry, timeout/stop rules and inference units. Keep the
earlier native correctness audit separate from the performance capture. This
preparation starts no full benchmark and makes no new comparative latency claim.
