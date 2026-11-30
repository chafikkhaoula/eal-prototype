# Signed access/revoke scheduling capture

This bounded study tests receipts 1.11 at sequence 11 using the existing actor
registry and the already published synthetic Observation. It executes 30 new
stateful trials, ten for each schedule below. It does not reuse the results of
the earlier unsigned 1.10 race study.

| Schedule | Submission rule | Required ledger result |
| --- | --- | --- |
| `access_first` | Prepare both candidates; commit access before broadcasting revoke | Access VALID/GRANTED, revoke VALID |
| `revoke_first` | Prepare both candidates; commit revoke before broadcasting access | Revoke VALID, old-policy access MVCC_READ_CONFLICT |
| `concurrent_submit` | Prepare both candidates; release two broadcasts together without waiting for a commit between them | Revoke VALID; access VALID if ordered before revoke, MVCC_READ_CONFLICT if ordered after it |

Every trial first re-enables consent with a new signed, expected-version upsert.
After the candidate pair, a freshly signed API access evaluation must commit a
DENIED receipt against the disabled policy. Four transactions are submitted per
trial: setup, candidate access, candidate revoke and the fresh evaluation.
The complete plan is 120 submissions: 60 HTTP business POSTs and 60 split-endorsed
candidate broadcasts. Endorsement-only proposals and read-only queries are not
counted as ledger submissions. No new publication, chaincode upgrade, registry
change or benchmark run is part of this helper.

## Patient and state boundary

Only the single patient already enrolled by the reviewed activation is used.
The accepted prerequisite history contains one publication and policies 1–3,
ending with revoked version 3. The 30 trials advance that same consent through
versions 4–63. These are repeated stateful trials on one patient and one host;
they are not independent patient samples or independently administered peers.
The original acceptance capture is required at SHA-256
`a9dec06e81eeba5f8ffa9f220e83938e76e0826df46f8a6a77d9dc93f8d75160`.
An unexpected policy or unjournaled receipt stops the run.

## Characterized JSON bridge failure and reviewed recovery

The first 1b1e44f live attempt stopped before its first candidate broadcast.
Its failed capture SHA-256 is
`7f170eade5989a278b80827722146a4de05750ee237ace946c8b898a823f57fc`.
It contains zero completed trials and one committed setup transaction, policy
version 4. Both candidate receipts have the same JSON values as their endorsed
payloads, but Python reserialization changes whitespace/property ordering. The
original native helper compared those JSON projections byte-for-byte and
returned `simulated receipt differs` before opening a broadcast connection.
The original synthetic Go-to-Go serialization control did not exercise this
Python bridge; the added regressions do.

Candidate receipt projections now use a strict structural JSON comparison
(duplicate properties and changed values are rejected). Exact signed proposal,
endorsement and envelope bytes remain checked. New candidates also retain the
exact endorsed receipt payload separately as base64, checked byte-for-byte.
Nested signed request/policy snapshot strings are never normalized.

`recover_signed_races_json_v2.py` is restricted to this reviewed failed archive,
original runner/client digests and unchanged private journal. It requires the
exact local pre-broadcast error log, seven read-only QSCC not-found responses
for both retired transaction IDs, equal before/after height 58299, and seven
matching timeline exports containing exactly the original ten receipts plus
the committed version-4 setup. Any unresolved query, changed history or other
failure stops before new business submissions.

Only after those checks does it create a separate
`signed-races-v2-json-recovery-<activation-prefix>` campaign. The original failed
archive/journal stay intact, and the failed archive is included in the new
evidence. The existing setup is preserved; both old signed candidate intents
are retired and replaced with fresh request IDs and freshly endorsed envelopes.
The 30-trial plan therefore retains 120 total submissions, including one
preserved setup and 119 planned new submissions. No completed or failed business
outcome is silently discarded: the original attempt completed zero trials, and
its technical failure, two unused candidates and setup provenance are retained.
Recovery is still subject to separate native archive audit after actual capture.

## Endorsement and evidence

`cmd/signed-race-client` is an operator tool, not chaincode or a deployed API
replacement. The Python coordinator unlocks enrolled actor keys locally and
passes signed envelopes to the helper. The helper runs from a content-addressed
file under the existing API container's `/tmp`, using its existing gateway MSP
signing identity. Enrolled actor private keys and session tokens are not sent
to that helper.

Both candidates are endorsed by the first reviewed three organizations,
Org1/Org2/Org3, before any broadcast. This matches the configured required
endorser count. Response payload equality, proposal hashes, gateway and
endorsement signatures, transaction IDs and serialized candidate envelopes are
checked. Both candidates must report the exact same consent key read version,
in addition to matching active policy snapshots. Their signed envelopes and
simulated receipts are preserved before submission.

The proposal response hash follows Fabric 2.5.4
[`GetProposalHash1`](https://github.com/hyperledger/fabric/blob/v2.5.4/protoutil/txutils.go):
SHA-256 of the serialized channel-header field, serialized signature-header
field, and input-only chaincode proposal payload, concatenated in that order.
Neither the `Header` protobuf wrapper nor the serialized entire `Proposal` is
the preimage. Transient data is excluded. Regression controls reject both of
those incorrect preimages.

The concurrent condition uses two TLS gRPC broadcast streams released by a
shared gate. The resulting ledger order is the observed schedule; client thread
order and orderer acknowledgement order do not decide the expected result.
An orderer SUCCESS response is not a commit assertion. Read-only QSCC block
queries locate each exact candidate envelope, block position and native
transaction validation flag. An invalid access candidate must have no committed
receipt in world state. The final capture uses the reviewed query-only `--hex`
adapter and includes all prerequisite blocks and all seven peer exports.

The two additional vendored orderer protobuf files come unchanged from
[`fabric-protos-go-apiv2` v0.3.4](https://github.com/hyperledger/fabric-protos-go-apiv2/tree/v0.3.4/orderer),
the version already pinned by the chaincode module. There is no module version
upgrade. The command and its TLS loopback regressions are built/tested in CI;
the resulting standalone Linux/amd64 artifact has source and binary manifests.

## Execution and interrupted runs

Use the pinned source command and trusted binary SHA supplied with the reviewed
artifact. Run `scripts/security/run_signed_races_v2.py` from the separate
operator directory, supplying `--activation-report`, `--activation-sha256`,
`--client-binary` and `--client-sha256`. Existing preparation, activation,
acceptance and capture-recovery dependencies are reused. Their hashes are
bound into this campaign's private journal.

Campaign identity is deterministic from the reviewed activation digest:
`~/eal-experiment-runs/signed-races-v2-<activation-prefix>`.
The private journal lives alongside the existing client key directory, never
inside the output archive. A nonblocking process lock prevents two copies of
this coordinator from running together. Every HTTP write and broadcast has a
durable intent recorded before it can be sent. Completed trials are skipped on
the same command. Interrupted intents are reconciled by read-only receipt or
transaction queries; they are never automatically rebroadcast. An unresolved
outcome or an expired unsubmitted candidate stops for review, preserving the
partial archive. Keep the same campaign and tools when resuming.

`SIGNED_RACE_CAPTURE=CAPTURE_COMPLETE` means the coordinator collected all 30
trials and the complete seven-peer capture. The native verifier remains pending
a separate review of the raw archive. It must verify committed actor intent,
policy history, endorsements, flags and exports, including the absence of
invalid candidates from committed receipts. SQL comparison, online matched
performance measurements, certificate-governance assumptions and off-chain
content-release enforcement are separate research boundaries.

Python state/recovery regressions and Go TLS loopback tests use synthetic
fixtures. Their passing status is not evidence that the user's 30 live trials
have run. Publish the actual archive and audit result separately after capture.
