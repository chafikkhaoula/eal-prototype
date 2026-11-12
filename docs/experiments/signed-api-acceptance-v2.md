# Bounded signed API acceptance after activation

Run `scripts/security/accept_signed_workflows_v2.py` from the separately extracted
operator directory, alongside the reviewed activation/preparation helpers. Supply
the public activation report and its reviewed SHA-256. The deployed application
stays at `d2bdbcc`; this helper neither rebuilds nor replaces a service.

The runner verifies the original prepared source/package, current canonical
container IDs and image IDs, seven definitions/installations, four package
approvals, registry/gateway pins, profile and clock. It requires the single shared
synthetic patient enrolled for this activation and an empty initial patient
timeline/policy. Credentials and encrypted actor packages stay in the original
private client directory. Keys are unlocked on the client; passwords, tokens and
private-key packages are not exported or installed in the gateway.

## Predeclared scope

There are 20 business HTTP POST attempts (six setup logins are separate):

| Cases | Expected distinct ledger receipts |
| --- | --- |
| One FHIR Observation publication, consent creation/update/revocation | Four |
| Two grants, organization denial, two purpose denials, post-revocation denial | Six |
| Replay the already committed creation request | No additional receipt; same original evidence |
| Tampered body, wrong session, wrong role, outside patient scope | No valid receipt |
| Organization injection, missing file part, wrong receipt type, unknown publication | No valid receipt |
| Stale expected policy version | No valid receipt; current policy unchanged |

These are functional acceptance controls, not independent replications, a latency
benchmark, the access/revoke scheduling study or a complete security evaluation.
This runner drives the HTTP API; it does not claim to have rendered the clinical
workspaces in a browser. Expected policy denials are valid committed decisions;
actor/target/schema rejection is a separate HTTP/proposal outcome.

## Interruption and evidence

The fixed campaign directory is derived from the activation-report digest.
Request intent is fsynced before sending. A persisted HTTP response can be
recovered without sending again. A signed write with an unknown response is
queried through its original receipt reference; it is never automatically
rebroadcast. If the result remains unknown, or an unexpected negative/publication
outcome occurs, the campaign stops and preserves it. Failed cases are not skipped
to manufacture a passing rerun. A truncated observation journal requires review.
An explicit duplicate control is part of the predeclared plan, not a transport
retry. Previously completed campaigns return their verified existing archive.

Publication uses a server-generated receipt ID and has no client idempotency
guarantee. A genuinely lost publication response therefore requires review,
including possible FHIR/IPFS effects; it is not automatically resubmitted.

The runner checks exact signed intent/actor/registry fields, publication/CID,
policy snapshots/hashes/versions, predecessor hashes, gateway public pin and the
expected decision/reason. It compares the full auditor view to the ten expected
receipts, then captures the contiguous native block interval and all seven
exports. Identical peer bytes/export projections are collection checks; they do
not by themselves authenticate blocks or establish independent custody.

The public ZIP contains activation/preparation reports, the public registry,
runner/dependency fingerprints, the plan, append-only observations, auditor
view, seven-peer capture, versioned summaries and a SHA-256 manifest. Exact
clinical HTTP bytes, command diagnostics and the mutable recovery journal stay
private. Known credential/token values are redacted from public JSON; opaque
non-JSON HTTP bodies stay in private diagnostics with their observed status and
body hash retained publicly. Authentication bodies are not logged publicly.

`PASS` means the bounded API assertions and capture collection passed. Any
read-only reconciliation is retained as `COMPLETE_WITH_RECONCILIATION`, including
the original HTTP failure. The native verifier remains explicitly pending raw
archive review. Preserve incomplete archives as well as successful ones.

## Next gate

Review the public archive and execute the separately implemented native verifier
in a keyless environment, using independently trusted digests where available.
Local hashes identify bytes; they are not independent authentication. Keep the
browser workflow checks, content/uncertainty controls, matched SQL comparison and
version-specific performance evidence separate. Historic 1.8/1.9/1.10 results
and manuscript claims are unchanged by this acceptance run.

References: [evaluation protocol](evidence-v2-protocol.md),
[activation procedure](../security/evidence-v2-activation.md), and
[Fabric transaction flow](https://hyperledger-fabric.readthedocs.io/en/release-2.5/txflow.html).
