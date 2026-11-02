# Atomic consent mutations and policy-bound receipts

The previous API submitted a consent mutation and a separate `CreateReceipt`.
Failure or interruption between them could leave an unaudited policy transition.
Reading the latest policy after submission could also return a later concurrent
version rather than the version created by that request.

## Contract invariant

Every successful consent mutation exposed by this contract stages the active
policy, its ConsentReceipt and its patient timeline index in one proposal RW set.
The public write methods are `UpsertConsentAndCreateReceipt` and
`RevokeConsentAndCreateReceipt`. All retain the existing gateway certificate guard.
The legacy public consent methods reject calls, including calls by the gateway.
Generic `CreateReceipt` rejects manual consent events and consent decision labels.

Upsert receives receipt ID, patient ID, allowed organization/resource JSON arrays,
purpose, enabled, validity bounds, expected version and profile version. Expected
version 0 means no prior policy; positive values must match the committed policy.
Revoke receives receipt ID, patient ID, expected version and profile version.
A stale version, duplicate receipt ID or failed precondition stages no writes.
Any error while staging returns a failed proposal, whose writes must not be committed.

Fabric does not provide read-your-writes during simulation. The methods construct
the new policy once and derive its receipt from that value; they do not call
`GetActiveConsent` after `PutState` to discover the new policy.

## Snapshot and time semantics

New ConsentReceipts carry the new policy's exact JSON string, its hash and, for
update/revoke, the previous policy snapshot and hash. New AccessReceipts also carry
the snapshot/hash of the policy evaluated in their transaction.

```text
policyHash = lowercase_hex(SHA256(UTF8("EAL_CONSENT_POLICY_V1\n") || UTF8(policySnapshotJSON)))
```

This is a versioned exact-byte encoding based on the Go `ConsentPolicy` struct's
JSON serialization, not RFC 8785 canonical JSON and not semantic equivalence of
different encodings. Verifiers hash the supplied string, without reserializing it.
The `ConsentPolicy` encoding/domain must be versioned if its fields/encoding change.
No claim is made that missing historical snapshots were reconstructed retroactively.

`updatedAt` and receipt `txTimestamp` use the same proposal timestamp. This timestamp
is proposal context, not an independently trusted block commit time. The receipts
record the transaction ID and authenticated gateway issuer, as in the existing guard.
All newly added receipt fields use both JSON omitempty and optional Contract API
metadata so older receipts remain readable through the contract dispatcher.

## API behavior

The `/consent` and `/consent/revoke` response shape remains policy plus receipt and
the existing top-level fields. One atomic Fabric operation replaces the two writes.
The API observes the current version, submits with that expected version and waits
for a validation event. It then reads the fixed receipt ID and checks its patient,
operation, version, issuer, policy hash, previous snapshot and requested values.
It returns the policy snapshot belonging to its receipt, not a reread of latest
active state that might already have advanced.

Version/MVCC conflicts return HTTP 409. An unobserved commit outcome returns HTTP
503 with the receipt ID for reconciliation. A lost submit response can be reconciled
from the committed receipt without resubmitting. No fallback to an unreceipted
consent write or a separate generic receipt is performed. The existing generic
Fabric client still permits fallback for explicit pre-submission connection errors;
errors after submission are not classified for this fallback.

## Tests and boundaries

The Go suite includes the original guard tests plus atomic create/update/revoke,
three injected write failures per mutation type, legacy bypass rejection, stale
version/duplicate ID checks, dispatcher/schema compatibility, issuer guards and
exact policy snapshot/hash binding. Fault tests use a proposal/commit model, not a
real Fabric consensus or concurrent network experiment.

The Python suite uses the pinned production API dependencies and real FastAPI
requests with mocked Fabric operations. It covers single submission, return of the
request's own snapshot, conflict and unknown-outcome responses, reconciliation,
snapshot/issuer mismatch rejection and unchanged default behavior of other callers.

The gateway remains trusted and `requestOrg` remains gateway asserted. This change
does not implement end-user organization authentication, clinical content release,
independent ledger signature verification or proof of complete audit exports.
Actual concurrent access/revocation must be tested separately on the upgraded network.
The earlier 19,500-attempt performance baseline is not rerun by source preparation.

## Activation

Source preparation is separate from activation. The next deployment must coordinate
the chaincode upgrade (planned version 1.10, sequence 10) and API image rebuild.
The current 1.9 API/chaincode services are not changed by installing this source patch.
An old API cannot successfully use the blocked legacy consent methods after that
chaincode upgrade; activate the matching API before resuming consent traffic.
Preserve the current channel endorsement policy, gateway binding and ledger state.

Primary references:

- https://hyperledger-fabric.readthedocs.io/en/release-2.5/readwrite.html
- https://hyperledger-fabric.readthedocs.io/en/release-2.5/txflow.html
- https://hyperledger-fabric.readthedocs.io/en/release-2.5/commands/peerchaincode.html
- https://hyperledger-fabric.readthedocs.io/en/release-2.5/chaincode_lifecycle.html
