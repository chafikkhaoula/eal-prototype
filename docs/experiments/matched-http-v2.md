# Matched signed-access HTTP pilot

This is a bounded deployment pilot, not the final performance evaluation. It
compares the activated EAL v2 Fabric API with the history-preserving
`EAL_SQL_REFERENCE_V1` SQLite implementation. It does not measure publication,
FHIR delivery, IPFS content retrieval, a browser workflow, or all blockchain/SQL
systems. Prior signed scheduling trials and native replay audits remain separate
correctness evidence.

## Request matrix and boundary

| Outcome | Enrolled session | Signed purpose | Expected committed decision |
| --- | --- | --- | --- |
| Granted | Requester in the policy organization | treatment | GRANTED |
| Organization denied | Other enrolled organization | treatment | DENIED: Requesting organization not allowed |
| Purpose denied | Requester in the policy organization | emergency | DENIED: Purpose not allowed |

Each outcome runs at 1, 5 and 10 concurrent clients. Each condition has **10
measured requests per backend**, one repeat, and one additional warmup batch of
`clients` requests. Totals are **90 measured + 48 warmups per backend**, 276 access
POSTs across both backends. The Fabric arm adds one untimed consent upsert and,
after successful validation, one untimed revoke. There are no new publications
and no registry or chaincode upgrade. The existing synthetic patient's committed
publication is the common target.

Each paired microbatch signs `clients` fresh envelopes and sends identical HTTP
body bytes to the two backends sequentially. Backend-first order alternates by
microbatch, including warmups. Clients start at a thread barrier. A new HTTP/1.1
connection is used per request. The pilot has only one measured microbatch at
10 clients, so backend order cannot be balanced within that single condition;
this is another reason not to infer performance from this pilot.

The interval uses the client's monotonic nanosecond clock: immediately before
HTTP send through response-body read and JSON parsing, including TCP connection
establishment. Envelope signing, login, header/body preparation, semantic
validation, evidence hashing/writing and reconciliation are outside the
interval. Both services require a committed, subsequently queried receipt before
returning success. A denied business decision is a successfully recorded access
decision, not an HTTP failure.

The response validator requires matching actor, signature, nonce, publication,
CID, patient, policy version/hash, purpose and decision. Common receipt
projections must agree across arms except `txTimestamp`, which is each backend's
actual proposal/server time. SQL retains its own `sqlCommitId` and
`storageBackend`; it never fabricates Fabric transaction IDs or issuer evidence.

## What is matched, and what differs

The isolated image derives from the **exact activated API image ID**, installs no
dependencies, and checks hashes of its frozen gateway source. It reuses that
gateway's authorization middleware, login/session validation, signed-envelope
verification, request handler and receipt ownership status handler. A separate
backend adapter supplies SQL storage and validates SQL commit provenance. The
SQL engine independently rechecks signed intent before committing. Fabric also
checks the signed intent in its endorsing chaincode executions.

The sidecar mounts only a fresh SQL database volume and the existing enrollment
identity volume read-only. Client signing keys and Fabric MSP private keys are
not mounted. It inherits configured API CPU/memory limits and binds only to
`127.0.0.1:18001`. Both gateways use one Uvicorn worker and the ordinary access
log path. The original API, UI, peer and orderer containers stay running.

SQLite uses a real WAL database, `synchronous=FULL`, transactions, immutable
receipt/history/nonce records and policy-version checks. Untimed initialization
replays the complete committed patient history, with original recorded times,
and verifies every common receipt projection. It orders by policy version and
then accesses belonging to that version; **this is topological initialization,
not a reconstruction of Fabric ledger order**. During HTTP measurements the SQL
clock is real UTC. Publication is a trusted common seed, not a separately timed
SQL publication trial.

SQLite is centrally administered. Fabric has multiple endorsers, ordering,
replicated validation and different custody/failure assumptions. Identical
requests and durable replies do not equalize these trust models or resource
costs. The host, filesystem, storage caching and fsync behavior constrain the
interpretation of durability. See the primary SQLite documentation for
[WAL](https://www.sqlite.org/wal.html) and
[`synchronous`](https://www.sqlite.org/pragma.html#pragma_synchronous).
The pilot records the SQLite version, source ID and compile options. Review
those before freezing the full protocol, including the documented
[WAL-reset fix and backports](https://www.sqlite.org/wal.html#the_wal_reset_bug);
an operating-system backport cannot be inferred from the numeric version alone.

## Operation and interruption

Run `scripts/security/run_matched_http_v2.py` using the existing v2 Python
environment and pinned activation report/hash. The pilot refuses an existing
campaign with a recorded start, a changed activated deployment, a policy that is
already enabled, another recognized experiment process, an occupied sidecar
name or an existing SQL database volume. The activation/preparation inputs,
source hashes and runtime facts are preserved.

Each write intent is fsynced before sending. Each arm is submitted once. A
timeout, rejection, missing receipt or changed projection stops the pilot and
preserves its evidence. Interrupted requests are **never automatically resent**,
re-signed, dropped or replaced by fresh samples. `--status` only archives the
existing observations and never starts a submission stage. An incomplete run
requires read-only investigation before any new campaign is designed.

Successful completion verifies the exact new receipt sets in a raw patient
export and the SQL export, preserves a consistent SQL backup, then revokes the
Fabric setup policy. The isolated SQL service stops; its volume remains intact.
On failure or PC shutdown, cleanup may not run and the temporary Fabric policy
may remain enabled; the report exposes whether the cleanup revoke was recorded.
No claim of automatic rollback is made. Power-off recovery starts with status
and read-only inspection, not another run command.

The public ZIP includes the matrix, source pins, environment, signed envelopes,
per-attempt timings/statuses/raw response bodies, receipt exports, SQLite backup
and manifests. Passwords, tokens, private keys, encrypted key packages, Docker
inspects with secrets and raw private command logs are excluded. Receipt IDs and
public enrollment data refer only to this synthetic test patient.

The per-condition report lists successful latency distributions and failure
counts separately, and excludes warmups. Pilot p95 values are descriptive; ten
requests are not a tail-latency study. It captures API-committed receipt evidence
and a raw timeline, **not a full independent native block audit of the
performance campaign**.

## Gate before a full run

Review the pilot ZIP and deployment facts first. Then freeze a separate full
protocol: outcomes, concurrency, requests per condition, independent repeat
schedule, warmups, backend-order balance, workload size/state growth, telemetry,
stopping rules, confidence-interval unit and durability/trust limitations.
Preserve all failed/interrupted campaigns in the research record. Do not pool
pilot samples with final measurements or choose a run merely because it has
zero errors. No full experiment is started by this tool.

## Automated validation

`test_matched_http_v2.py` runs the SQL HTTP gateway over real loopback TCP with
the frozen gateway's actual authentication and crypto code: grant/denials,
tampering/session/scope checks, replay, status ownership, ten distinct concurrent
clients and persistence after service exit. Coordinator controls verify exact
pairing, matrix accounting and stopping after an ambiguous arm. These are
synthetic regression fixtures, not live Fabric performance evidence.

`test_sql_http_docker_v2.py`, explicitly enabled on an isolated CI daemon,
builds the actual derived image, seeds the new database, starts the read-only
enrollment mount configuration, submits a signed HTTP access and checks the
same committed receipt after a container restart. It uses no real patient keys,
Fabric connection or production volumes.
