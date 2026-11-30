# EAL evidence v2 — implementation checkpoint (2026-11-10)

**Historical checkpoint from the interrupted environment. The implementation has since been recovered and published in this branch.** See [current source overview](../../README.md), [validation](../experiments/evidence-v2-validation.md) and [activation](../security/evidence-v2-activation.md). The observations and recovery plan below describe the earlier interruption and are not the current check results.

Base: `eal-atomic-consent-receipts`, commit `303e37aedd457233e7a0d66ea4c8bfd91940f881`. Existing publication evidence and deployed chaincode 1.10 / sequence 10 must remain version-labelled. No live Fabric transactions, API activation, merge or network upgrade were performed during this work.

## Central research question

Can a reviewer reconstruct which enrolled actor authorized a request for a particular published clinical object, under which policy version, from committed evidence rather than trusting a caller-supplied institution/category or the latest policy?

This is an application-specific evidence protocol using existing Fabric consensus and MVCC. History-preserving SQL with atomic transactions and signatures remains a necessary comparison. Institutional governance benefits require separate administration; a co-located prototype cannot establish that independence. No first-of-its-kind claim or journal acceptance claim follows from this implementation.

## Four connected workflows

| Workflow | Responsibility | Evidence binding |
|---|---|---|
| Publish | Validate a Bundle, store content, anchor a publication receipt | The committed publication fixes patient, resource type and file/Bundle CID. Gateway publication/clinical assertions remain trusted. |
| Consent | An enrolled authority signs a versioned mutation | Expected predecessor, incremented policy, current/previous snapshot hashes, receipt, timeline index and request nonce are written atomically. |
| Access | An enrolled requester signs the selected publication and purpose | Institution comes from the trusted public actor registry; CID/resource type come from the committed publication. The contract evaluates the policy it reads. |
| Audit | Inspect explicit references and independently replay bounded raw evidence | Check signed intent, target, policy history, exact native transaction writes, validation outcomes and peer export completeness together. |

`GRANTED` records a policy decision. It does not itself implement protected off-chain download, key distribution, clinical truth validation or retroactive control of existing copies.

## Implemented locally, awaiting source recovery/publication

- Operator-enrolled users with salted password hashes and a random required session secret; removed hardcoded demo accounts/secret.
- Public actor registry with actor ID, institution, role, P-256 SPKI key and explicit patient scopes. Registry intentionally empty in default source: signed writes fail closed until provisioning and a coordinated chaincode upgrade.
- Exact UTF-8 signed requests for consent upsert/revoke and access evaluation, checked in API and chaincode. Old public unsigned mutation/access entry points reject writes; legacy reads remain.
- Client-side encrypted key packages; browser WebCrypto signing; private keys stay outside the gateway and repository.
- Deterministic request receipt IDs, nonce reads/writes, explicit expected policy versions, commit-event waiting, exact receipt reconciliation and unknown-outcome handling without blind resubmission.
- Access targets an actual validated PublishReceipt and selected file/Bundle CID. Caller-supplied requesting institution/resource category cannot override registry/publication fields.
- SQLite WAL outbox with durable pending acknowledgement, primary-key/content binding, CAS claims and query-only reconciliation of unresolved in-flight entries after restart.
- Clinical document path computes a hash-only CID and validates before adding the file; a changed stored CID stops before FHIR submission or ledger anchoring. Later cross-store partial failures remain possible.
- Four user workspaces; Benchmark page removed. Restricted backend diagnostics and a client-side signed measurement CLI retained separately.
- Audit shows explicit publication IDs and policy hashes, with enrolled patient scope checks.
- Separate Go verifier for a complete anchored native Fabric evidence window, plus signed protobuf adversarial fixtures.
- Operator preflight/capture/provisioning utilities. The measurement CLI journals every completed attempt with fsync and keeps deterministic receipt references on lost replies.

## Wire protocol and invariants

The envelope is `{"body":"<exact JSON string>","signature":"<unpadded base64url>"}`.

The closed body contains `schema=EAL_SIGNED_REQUEST_V1`, `actorId`, `operation`, `requestId`, timezone-qualified `issuedAt`/`expiresAt`, `patientPseudoId`, `profileVersion` and operation parameters.

- Sign exact bytes `UTF8("EAL_SIGNED_REQUEST_V1\\n" + body)` using ECDSA P-256/SHA-256. The prefix ends in one LF byte. Signature wire encoding is 64-byte P1363 `r || s`, unpadded base64url, not DER.
- Consent upsert parameters: `allowedOrgs, resourceTypes, purpose, enabled, validFrom, validUntil, expectedVersion`.
- Consent revoke parameter: `expectedVersion`.
- Access parameters: `publishReceiptId, targetPart, purpose`; `targetPart` is `file` or `bundle`.
- Reject duplicate/unknown JSON members, null or missing parameters, noncanonical encodings, excessive nesting/size, role/scope mismatches and invalid signatures.
- Lifetime is positive and at most five minutes. API preflight uses its clock; chaincode uses the trusted gateway proposal timestamp, which is not independently trusted wall time.
- Receipt ID is `signed-` plus lowercase SHA-256 of UTF-8 actor ID, one NUL byte and request ID. The corresponding absent nonce read and body-hash write belong to the same transaction.
- The policy snapshot hash uses `EAL_CONSENT_POLICY_V1` plus one LF byte and the exact versioned Go JSON encoding. It is not RFC8785 canonical JSON.
- Endorsement is a candidate result. Invalid MVCC transactions do not create committed policy/nonce/receipt state. An access committed before revocation remains historically valid.

## Recorded local validation before interruption

Observed in the local environment:

- API unittest suite: **65 tests passed**, including current identity/signed API controls, outbox concurrency/process-exit controls, upload controls and retained historical helper regressions. Historical router fixtures are test-only; their tests do not validate current public signed endpoints.
- Go `test -race -mod=vendor ./...` and `vet -mod=vendor ./...` completed successfully for the contract and verifier packages.
- The native verifier fixture contains six generated candidate envelopes, five valid and one MVCC-invalid. Its altered signed fixtures and export/window controls are unit regressions, **not new live Fabric experiments**.
- A public Node WebCrypto UTF-8 signature vector was accepted by Go and Python.
- UI production build passed; historical collector helper regressions: **16 passed**.
- Three new rendered browser regressions were written, but Chromium failed to start under local socket restrictions. **Browser validation did not pass.** The execution environment subsequently became unavailable.

These local edits/results cannot yet be reproduced from this branch because their source has not been uploaded. Full diffs, reproducible validation records and CI must accompany the implementation commit.

## Trust boundaries and limitations

Manual enrollment proves the relationship asserted by the enrolling operator, not real employment or patient/representative identity. Purpose remains declared. The compiled registry is static: contract-level key revocation/rotation requires a coordinated registry/chaincode upgrade; disabling only a web account is not contract-level revocation.

The bounded offline verifier expects `mychannel`, `receipts` version 1.11, complete predecessor history and point-read MVCC. It checks envelope/endorsement signature integrity and configured MSP labels, but does not validate full MSP CA chains, revocation/configuration history or orderer signatures. Capture validation metadata and independently established capture/registry digests are trust assumptions. Hashing an untrusted archive alone does not authenticate it. Matching seven named captures does not demonstrate seven independent custodians.

The gateway remains trusted for publication assertions, clock and request availability. Publication is not independently actor-signed in this iteration. No full cross-store rollback, protected data-release service, production security certification or clinical compliance certification is claimed.

## Next work after restoring the local environment

1. Recover `/workspace/scratch/57f12a61f479/eal-implementation/repo` and inspect its complete uncommitted diff; preserve all existing evidence.
2. Finish activation/evaluation documentation and CI; verify packaging excludes private keys, credentials, runtime databases, node_modules and local toolchains.
3. Run the new rendered browser regressions in a usable environment; review unresolved behavior rather than declaring a pass.
4. Commit the recovered source onto this branch and open a draft PR targeting `eal-atomic-consent-receipts`. This checkpoint should remain as provenance or be superseded explicitly.
5. Obtain a read-only WSL preflight of current definition, gateway public certificate fingerprint, images and container status.
6. Provision synthetic public actors/explicit patient scopes and coordinate the next chaincode definition (planned 1.11 / sequence 11 only if current definition is still 1.10 / sequence 10) with a matching API rebuild. Preserve endorsement policy, gateway pin, volumes and old evidence.
7. Run bounded live signed lifecycle/race/target/actor controls and independent raw-window verification. Keep new v2 evidence separate from historical UI/performance measurements. Do not automatically rerun thousands of unrelated workflows.
8. Update manuscript claims only from reviewed evidence at the exact deployed source/registry/version. A matched online SQL comparison remains separate work if comparative performance is claimed.

## Primary references

- [Fabric transaction flow](https://hyperledger-fabric.readthedocs.io/en/release-2.5/txflow.html)
- [Fabric read/write sets and MVCC](https://hyperledger-fabric.readthedocs.io/en/release-2.5/readwrite.html)
- [Fabric endorsement policies](https://hyperledger-fabric.readthedocs.io/en/release-2.5/endorsement-policies.html)
- [Fabric peer query and waitForEvent CLI](https://hyperledger-fabric.readthedocs.io/en/release-2.5/commands/peerchaincode.html)
- [WebCrypto ECDSA](https://www.w3.org/TR/2017/REC-WebCryptoAPI-20170126/#ecdsa)
- [SQLite WAL](https://sqlite.org/wal.html) and [synchronous pragma](https://sqlite.org/pragma.html#pragma_synchronous)
