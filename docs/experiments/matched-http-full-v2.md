# Matched signed HTTP evaluation: frozen five-round protocol

This is a new online campaign using the separately prepared SQLite 3.54.1 image.
The earlier 3.46 pilot and the 138 recorded-time compatibility replays are excluded
from its performance samples. The activated API/UI and receipts 1.11/sequence 11
remain deployed. There is no new publication, benchmark endpoint or chaincode upgrade.

## Design fixed before the first measured request

`scripts/experiments/matched_full_v2.py::plan()` defines the complete schedule.
Its canonical JSON and SHA256 are saved before business writes. It contains five
operational rounds. Each round randomizes the nine outcome/client conditions
using the fixed seed `EAL_MATCHED_HTTP_FULL_V1_20261115`. Within **every** condition
and round exactly half of the measured microbatches start with each backend.
The full first-backend schedule, including warmups, is retained in PLAN.json.

| Quantity | Each backend, each round | Each backend, five rounds |
| --- | ---: | ---: |
| Outcomes: granted, denied organization, denied purpose | 3 | 3 |
| Concurrent clients per synchronized microbatch | 1, 5, 10 | 1, 5, 10 |
| Measured requests per outcome/client condition | 100 | 500 |
| Total measured requests | 900 | 4,500 |
| Warmups, one microbatch per condition | 48 | 240 |

There are at most **9,480 access HTTP POSTs** across both arms and **10 additional
untimed Fabric consent mutations** (enable/revoke once per round): 4,750 planned
new Fabric transactions. No new publications or clinical file reads are measured.

Both arms receive the identical freshly signed JSON envelope and the same current
JWT. Authentication, signature, role, patient, publication and purpose checks
use the frozen native API code; SQL adds no fake Fabric transaction identity.
An allowed access and a policy denial both require a durably committed decision
receipt. HTTP errors, malformed responses and semantic errors are failures.

The timer starts immediately before sending a request on a fresh HTTP/1.1 TCP
connection and ends after complete response-body read and JSON parsing. Signing,
JWT refresh, thread/barrier setup, semantic validation and evidence persistence
are outside the interval. Closed-loop microbatches start clients together, wait
for one arm, then run the paired arm. This does not estimate open-loop saturation
throughput. There are no replacement requests, automatic business-write retries,
timeouts discarded as outliers, or response-based changes to the schedule.

## History, image and environment

The first round requires the exact reviewed post-pilot history: 254 receipts and
disabled policy v65, reconstructed from the SHA-pinned original pilot archive.
Each following round requires the exact final native history of its sealed
predecessor. Each round enables one new policy version, then starts a **new SQL
volume** seeded with the complete current native history and matching policy.
Initialization is untimed recorded-time topological replay, not native block-order
reconstruction. The SQL service then uses live UTC during HTTP requests.

Both histories grow by 948 access receipts per round. Expected native receipt
counts after each cleanup are 1,204; 2,154; 3,104; 4,054; 5,004. Setup/cleanup
versions are 66/67, 68/69, 70/71, 72/73, 74/75. The SQL snapshot is taken **before**
native cleanup; that deliberate one-version difference is recorded explicitly.

BASELINE.json must match the completed private preparation owner, activation,
actual tool source hashes and command-line-pinned image ID. Its library must be
SHA256 `1655dfc0c58af6576b1d7deb0df5766f60cc5ab5b7cb793e4c222a2dae9ff035`.
Every SQL service also proves the **actually mapped** library digest, upstream
source ID and SQLite version via `/health/sqlite-build`. No image is rebuilt by
this runner. The SQL container has the existing identity volume read-only, its
own database volume, loopback-only port 18001, one worker and the API's resource
limits; it has no gateway MSP or actor private-key mount.

All seven peer definitions, package approvals, deployment IDs, registry, gateway
certificate and clock are checked before each round. The running Fabric network,
HAPI, PostgreSQL and IPFS remain present for both arms. Per-round preflight facts,
WSL hardware/counters and resource limits are retained. Background proc counters
are sampled nominally every two seconds; selected Docker stats and SQL **file
sizes** nominally every 15 seconds. Actual UTC/monotonic timestamps accompany
samples, including probe delays/errors. No telemetry connection opens SQLite or
requests a WAL checkpoint. The bounded API/SQL/orderer logs retain runtime warnings.

## Durable evidence and interruption behavior

Each microbatch gets a durable immutable signed intent **before** submission.
Each arm gets its own armed marker, original status/body/timing file and semantic
validation file. A seal binds their hashes after paired validation. Private
checkpoints contain only small metadata, not a growing duplicate of all replies.
The final receipt exports must account for every original and newly observed
receipt, with no extra writer or nonce reuse. SQL also performs integrity/foreign
key checks and a consistent SQLite backup. The post-cleanup Fabric export and
disabled policy are checked and retained.

Each successful round immediately produces its own ZIP with a recursive SHA256
manifest. `--round N` runs only that round; without it, the remaining five rounds
run sequentially. A completed round is checked and reused without resubmission.
`--status` only packages existing evidence; it does not use Docker, HTTP or signing.
A started incomplete round is **not** automatically rerun: its preserved failures,
unknown outcomes and missing latency remain part of the record. Whole completed
rounds survive a later interruption. Stopped SQL containers and volumes remain
available for review; there is no automatic cleanup of historical evidence.

## Analysis and scope

The descriptive unit is the operational round, with microbatches nested inside it.
Report attempts, failures, successful median and linearly interpolated P95 per
outcome/client/backend/round, followed by the range and median of the five round
summaries. Warmups are labeled and excluded. Do not treat 500 dependent requests
as 500 independent repetitions or manufacture request-level confidence intervals.
Backend order is balanced within conditions; state size and run order remain
reported covariates. System/probe failures remain visible in the raw archive.

Five rounds on one synthetic patient and one WSL host do not demonstrate clinical
validity or broad scalability. Replicated Fabric and a centrally administered SQL
database have different trust/custody and resource costs. Faster SQL alone is not
an argument against the evidence-binding/security properties. This campaign checks
HTTP receipts, timeline exports and SQL persistence; independent native-block
security verification remains a separate result. A successful capture is labeled
`CAPTURE_COMPLETE_PENDING_ARCHIVE_REVIEW` until its raw archives are reviewed.

Primary method references: the frozen [HTTP timer](../../scripts/experiments/matched_http_v2.py),
[full schedule and evidence store](../../scripts/experiments/matched_full_v2.py),
[operator](../../scripts/security/run_matched_full_v2.py),
[corrected baseline](sqlite-baseline-v2.md), and SQLite's documentation on
[WAL](https://www.sqlite.org/wal.html) and
[synchronous FULL](https://www.sqlite.org/pragma.html#pragma_synchronous).
