# History-preserving SQL reference: functional gate

`scripts/experiments/sql_reference_v2.py` is an isolated SQLite implementation
of the signed-request/policy/receipt state machine. It does not replace an API
or Fabric service. It provides an explicit first gate before an online matched
SQL comparison is designed and deployed.

## Shared semantics

The reference verifies exact P-256 signed request bytes, canonical base64url,
enrolled actor identity/role/patient scope, a caller-provided trusted session and
operation context, signed lifetime and profile. Institution comes from the public
registry; resource and selected CID come from the stored publication. Unknown
fields, duplicate JSON members and invalid parameter types are rejected.

Consent create/update/revoke, its current policy, an immutable versioned history,
the receipt and nonce consumption commit in one SQL transaction. Mutations check
the expected current version. Access reads its publication and policy in the
same transaction that writes the decision receipt. Exact retries return the
existing record; another body/signature cannot overwrite that nonce. Historical
policies remain available after revocation.

Policy snapshots use the versioned Go struct field order/escaping and integer
nanosecond timestamp handling needed by `EAL_CONSENT_POLICY_V1`; this is not a
claim of RFC8785 canonicalization. `projection()` declares which actor, intent,
target, policy and outcome fields are compared. Fabric transaction IDs and issuer
fields are not forged for SQL. SQL records carry their own declared backend and
commit identifiers.

## Storage and isolated controls

The database is created exclusively. Registry/profile/schema pins are checked on
open. It uses WAL, `synchronous=FULL`, foreign-key constraints, `BEGIN IMMEDIATE`
write transactions, unique actor/nonces and preserved policy versions. Receipts,
history, metadata and consumed nonce rows have application SQL update/delete
guards. A database administrator can still replace a database or remove guards;
these are not independent custody or tamper-proof storage guarantees.

Tests cover signature/route/session/role/patient binding, target substitution,
strict JSON and types, nanosecond validity boundaries, policy predicates,
unchanged state after rejection, history after reopen, atomic rollback,
concurrent duplicate requests, competing expected versions and visibility to a
second connection. Separate child processes exit before and after commit to
check recovery and idempotent reconciliation. These process-exit controls do
not certify durability during hardware power loss. Backup uses SQLite's backup
API, not a copy of a live database file without its WAL.

## Replay of reviewed operator evidence

`scripts/experiments/compare_sql_reference_v2.py` takes the original acceptance
ZIP and its reviewed digest, a PASS native audit report and its reviewed digest,
and a new output directory. It checks manifest coverage, enrollment/activation
bindings, captured receipts, original request order and native history order.
It never executes source files found in the uploaded archive.

The publication is a trusted seed from the reviewed source. The other 19 cases
are replayed from their exact signed envelopes. The nine committed signed
requests use their recorded proposal times, so policy snapshot bytes/hashes can
be compared. Rejections and the explicit replay use recorded request-intent
times. No actor private key, live gateway, Docker service or Fabric submission is
needed. All SQL rejection paths must leave the database unchanged. A difference
stops the replay and preserves a FAIL report and database snapshot.

Outputs include the ordered case comparisons, full SQL export, preserved
policy history, SQL database and a consistent backup. The engine/driver hashes,
SQLite/Python versions, source archive and native-report digests are recorded.

The measured result is **offline functional agreement**: 19 signed outcomes and
nine committed receipt projections, plus one seeded publication. It is not 20
new publication/access trials. It does not repeat FHIR validation, IPFS storage,
HTTP authentication, signing, networking or Fabric endorsement. No latency,
throughput, speed improvement or consensus conclusion can be inferred.

## Next gate: matched online comparison

An online comparator still needs authenticated HTTP binding, identical clinical
validation/storage work and payloads, server-chosen clocks, equivalent client
signing rules and a declared durable-commit response boundary. Hardware,
placement, durability settings, warm-up and errors must be recorded. SQLite
serializes writers; it does not reproduce the separate Fabric endorsement,
ordering and MVCC stages. A scheduling experiment must describe those differing
execution models rather than inventing identical invalid-transaction counts.
Neither baseline should be weakened to latest-policy-only storage to produce
an apparent blockchain advantage.

References: [evaluation protocol](evidence-v2-protocol.md),
[SQLite transactions](https://www.sqlite.org/lang_transaction.html),
[WAL and synchronous writes](https://www.sqlite.org/wal.html),
[SQLite backup API](https://www.sqlite.org/backup.html), and
[Python sqlite3](https://docs.python.org/3/library/sqlite3.html).
