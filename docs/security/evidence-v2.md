# Signed, publication-bound evidence v2

## Scope

A caller-supplied institution/category and the latest policy cannot establish which actor requested a particular published object or which policy an earlier transaction read. EAL v2 binds enrolled actor intent, immutable publication reference, policy snapshot and committed receipt. Existing atomic consent transitions from v1.10 remain private helpers; public unsigned consent/access entry points reject writes. Legacy records remain readable.

This is a versioned application protocol on Fabric. It is not a new consensus algorithm, a FHIR Consent/AuditEvent serialization, or a protected download service.

## Identity and key lifecycle

An operator verifies each actor's institution, role and explicit patient scope. `provision_identity.py` creates a public `EAL_ACTOR_REGISTRY_V1` roster, password directory and encrypted client key packages. The exact public roster bytes are compiled into `actor_registry_policy.go` and mounted read-only in the API. Each v2 receipt commits to their SHA-256.

Local login uses salted PBKDF2-HMAC-SHA-256 with 600,000 iterations and a required random HMAC session secret. Sessions expire after one hour and enrollment is rechecked on each authenticated request. There are no built-in demo credentials. This prototype authentication is not an OIDC/SMART deployment and does not independently prove real employment, patient identity or representative authority.

Client key packages use P-256, PBKDF2-HMAC-SHA-256 and AES-256-GCM, with actor ID as authenticated associated data. Private packages and plaintext delivery credentials are created outside the repository and gateway. The browser imports a non-extractable signing key into tab memory; packages/passwords/private keys are not stored by the application. Compromised client endpoints or malicious served JavaScript are outside this protection.

The contract registry is static for a deployed definition. Contract-level revocation, rotation or roster change requires coordinated registry/chaincode activation. Disabling a web account alone does not revoke contract authority. Preserve historical public registries for verification.

## Exact signed encoding

The three consent/access POST endpoints accept only an envelope with `body` (an exact JSON string) and `signature` (unpadded base64url). The closed body contains:

```json
{
  "schema":"EAL_SIGNED_REQUEST_V1",
  "actorId":"requester1",
  "operation":"ACCESS_EVALUATE",
  "requestId":"unique-client-request",
  "issuedAt":"2026-11-10T12:00:00Z",
  "expiresAt":"2026-11-10T12:04:00Z",
  "patientPseudoId":"synthetic-patient",
  "profileVersion":"eal-ig-lite-1.0.0",
  "parameters":{"publishReceiptId":"committed-publication-id","targetPart":"bundle","purpose":"treatment"}
}
```

Sign the exact UTF-8 bytes of `EAL_SIGNED_REQUEST_V1`, one LF byte, and `body`, using ECDSA P-256/SHA-256. Encode the signature as two 32-byte unsigned big-endian integers, `r || s` (64-byte P1363), then unpadded base64url. DER ECDSA signatures are not the wire format. Public keys are SPKI DER in unpadded base64url.

There is no JSON canonicalization: preserve the signed string verbatim. Reject duplicates/unknown fields, missing/null parameters, invalid types/encodings, excessive nesting and bodies over 16 KiB. Actor/request IDs are bounded ASCII identifiers. Lifetime is positive and at most five minutes. API preflight checks its clock; chaincode checks the gateway proposal timestamp, which is **not independently trusted wall time**.

| Operation | Exact parameter keys | Required enrolled role |
|---|---|---|
| CONSENT_UPSERT | allowedOrgs, resourceTypes, purpose, enabled, validFrom, validUntil, expectedVersion | ConsentManager or Admin |
| CONSENT_REVOKE | expectedVersion | ConsentManager or Admin |
| ACCESS_EVALUATE | publishReceiptId, targetPart, purpose | Requester or Admin |

Validity bounds are timezone-qualified RFC3339 timestamps or empty strings. The initial expected policy version is zero. Access requires an existing policy and a committed validated publication. The selected part is `file` or `bundle`; pending queue IDs are not publications. Institution is registry-derived and resource/CID are publication-derived. Purpose remains declared, not proof of subsequent use.

## Transaction invariants

1. The Fabric creator must match the retained gateway MSP/certificate pin. Actor signature, role and patient scope must match the enrolled public entry.
2. The signed publication ID resolves to a validated PublishReceipt for the signed patient. Its resource type and selected CID determine the access target.
3. The contract computes the decision from the policy it reads, registry institution, published resource type, declared purpose and proposal time. It records the exact policy snapshot/version/hash; no client-supplied authoritative GRANTED value is accepted.
4. A consent mutation reads the expected predecessor, increments version and writes policy, receipt, timeline index and nonce in one Fabric transaction.
5. Receipt ID is `signed-` plus lowercase SHA-256 of UTF-8 actor ID, one NUL byte and request ID. The absent nonce read and request body hash write at `actor-request:<receiptId>` protect against reuse, including concurrent validation conflicts.
6. Endorsement is a candidate result. MVCC-invalid transactions do not create committed policy/nonce/receipt state. An access endorsed before revocation can be invalidated if revocation commits first. An access committed first remains historically valid; revocation is not retroactive erasure.

Policy snapshot hash is SHA-256 of `EAL_CONSENT_POLICY_V1`, one LF byte and the exact versioned Go JSON bytes. This encoding is not RFC8785 canonical JSON.

## Runtime and cross-store limits

Signed submissions wait for commit events and reconcile the same deterministic receipt. The API checks exact intent/actor/enrollment, gateway origin, target, snapshot, decision and version fields before returning `committed`. Lost responses retain their reference. The browser blocks new requests while unresolved and checks the existing receipt after reload. `not_observed` does not prove that a delayed transaction can never commit. CAS/MVCC conflicts are separate outcomes.

Asynchronous publication returns a durable SQLite outbox acknowledgement as `pending`, not Fabric commitment. WAL/FULL synchronization, primary-key/content binding and CAS claims avoid JSON overwrite races. In-flight/unknown entries after restart are query-only and are not automatically rebroadcast. Operators process pending rows through restricted `/flush`; the publisher can inspect the existing queue reference. Process-exit tests are not hardware power-loss certification.

Clinical document publication computes a hash-only CID, validates its referencing Bundle, then adds the file and checks the returned CID. Validation rejection adds no file and submits no FHIR transaction. Later IPFS/FHIR/Fabric failures can still leave partial effects: there is no cross-store atomic rollback or complete saga recovery. The Admin raw file utility lies outside this clinical workflow and reports `stored`, not ledger commitment.

Publication validation/provenance remains a gateway assertion; publication is not independently actor-signed in this iteration. The gateway can omit requests or misstate time/clinical assertions. Content availability, real purpose, identity truth, encryption/key distribution and every off-chain data release are not established by an AccessReceipt.

## Separate offline verification

### Original replay verifier

The Go verifier under `cmd/evidence-verifier` does not import the chaincode evaluator. It checks native protobuf block data hashes/adjacent links, creator/nonce transaction IDs, gateway envelope signatures, proposal hashes, endorsement signature integrity, intent/target/policy binding, exact nonce/index/policy/receipt writes, point-read MVCC consistency and seven named exports against valid writes. Invalid candidate receipts cannot appear as committed export entries.

The closed profile expects `mychannel`, `receipts` version 1.11, three distinct configured MSP labels among Org1–Org4, a complete controlled window and point reads. Predecessor versions outside the capture fail `INCOMPLETE_WINDOW`. Configuration/lifecycle transactions, other chaincodes and unsupported statuses are rejected. Use fresh synthetic patients and include their initial publication and policy creation.

Capture/registry digests must be independently established. Local hashing alone authenticates neither source. Full MSP CA chains, revocation/configuration history and orderer signatures are not validated; captured validation metadata is part of the anchored evidence assumption. Endorser labels/signatures are not independent membership or institutional governance proof. Seven matching co-located peer captures are not seven independent custodians. A separate implementation does not imply a third-party audit.

### Anchored replay verifier

The [anchored command](../../services/fabric/chaincode/receipts-go/cmd/evidence-verifier-anchored) also checks the orderer signatures, channel membership, committed endorsement policy and transaction envelope boundaries using pinned channel and definition blocks. Its report covers only the stated block window. The study used anchors from one operator.

## Primary references

- [Fabric transaction flow](https://hyperledger-fabric.readthedocs.io/en/release-2.5/txflow.html), [MVCC/read-write sets](https://hyperledger-fabric.readthedocs.io/en/release-2.5/readwrite.html), [endorsement policies](https://hyperledger-fabric.readthedocs.io/en/release-2.5/endorsement-policies.html).
- [Peer CLI raw query / waitForEvent](https://hyperledger-fabric.readthedocs.io/en/release-2.5/commands/peerchaincode.html).
- [WebCrypto ECDSA](https://www.w3.org/TR/2017/REC-WebCryptoAPI-20170126/#ecdsa), [DER/P1363 conversion primitives](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/utils/).
- [SQLite WAL](https://sqlite.org/wal.html), [synchronous](https://sqlite.org/pragma.html#pragma_synchronous), [atomic commit](https://sqlite.org/atomiccommit.html).
