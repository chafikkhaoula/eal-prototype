# EAL Final Evaluation Protocol

Protocol ID: `eal-final-evaluation-v1`

Frozen date: 2026-09-17

Implementation base: branch
`eal-scientific-alignment`, commit `04d8550`.

## Objective

This protocol evaluates EAL as a complete,
FHIR-centered permissioned-blockchain
accountability layer. It measures correctness,
integrity, access-decision accuracy, audit
completeness, latency and throughput.

This is an EAL-only evaluation. It does not
include a relational-database baseline and does
not claim that blockchain is universally faster
than a conventional database.

## Research questions

1. Does EAL validate clinical data before
   immutable anchoring?
2. Are publish, consent, access and audit
   operations completed correctly under
   controlled concurrency?
3. What latency and throughput are observed at
   1, 5 and 10 closed-loop clients?
4. What overhead is associated with FHIR
   submission and CID-integrity verification?
5. Are granted and denied access decisions
   correctly represented by atomic ledger
   receipts?

## Fixed environment

- Three Fabric orderers.
- Four organizations.
- Seven peers.
- Channel: `mychannel`.
- Synthetic experimental data only.
- Exact container image IDs, host metadata,
  channel heights and source hashes must be
  captured with the final evidence.

## Performance design

Each normal condition uses:

- 10 warm-up requests, excluded from analysis;
- 100 measured requests per run;
- 3 independent measured runs;
- closed-loop clients of 1, 5 and 10;
- 5 seconds between measured runs;
- 10 seconds between conditions;
- deterministic shuffled condition order with
  seed `20260917`.

The same-patient consent-update condition is
measured with one client only. This avoids
treating Fabric MVCC contention as ordinary
operation latency.

## Frozen workload matrix

| Workflow | Scenario | FHIR | Clients |
| --- | --- | ---: | --- |
| Publish | `sync` | No | 1, 5, 10 |
| Publish | `sync` | Yes | 1, 5, 10 |
| Consent | `update_same_patient` | No | 1 |
| Consent | `revoke_unique_patients` | No | 1, 5, 10 |
| Access | `granted` | No | 1, 5, 10 |
| Access | `denied` | No | 1, 5, 10 |
| Audit | `timeline_only` | No | 1, 5, 10 |
| Audit | `timeline_plus_cid` | No | 1, 5, 10 |

This gives 22 measured conditions and 6,600
measured requests.

## Correctness campaigns

- 100 valid publish cases must be FHIR-valid,
  CID-matched and anchored.
- Four invalid-data classes contain 20 cases
  each. All 80 invalid cases must be rejected
  before anchoring.
- A fresh lifecycle test must produce exactly:
  `PUBLISH`, `CONSENT_CREATE`,
  `ACCESS_GRANTED`, `ACCESS_DENIED`.
- Timeline IDs must match raw ledger receipt
  IDs.
- CID values must match across API response,
  IPFS recomputation and ledger receipt.

## Metrics and analysis

Request-level latency is reported using median,
IQR, P95, P99, minimum and maximum.

Across the three runs, throughput and aggregate
latency are reported using mean, sample standard
deviation, minimum and maximum. The run, not
each individual request, is the statistical unit
for run-level variability.

Results are descriptive for this fixed prototype
environment. They are not generalized to
production-scale or geographically distributed
deployments.

## Acceptance criteria

- 100% measured completion.
- 100% access-decision correctness.
- 100% valid-publish success.
- Zero invalid cases anchored.
- 100% audit CID verification.
- No fatal or panic event in runtime logs.
- Evidence manifest and archive checksums pass.

## Deliberate exclusions

Database comparison is outside this article.

Asynchronous publish is excluded because its
response and flush boundaries are not directly
equivalent to synchronous end-to-end timing.

Repeated consent-creation latency is excluded
because the persistent ledger is not reset
between runs. Fresh consent creation remains
verified by the lifecycle correctness test.

Multi-host deployment, privacy-enhancing
computation and large-scale production testing
remain limitations and future work.

## Authoritative references

- HL7 FHIR resource validation:
  https://hl7.org/fhir/R4/validation.html
- Hyperledger Fabric transaction flow:
  https://hyperledger-fabric.readthedocs.io/en/latest/txflow.html
- NIST/SEMATECH Engineering Statistics Handbook:
  https://www.itl.nist.gov/div898/handbook/
- OpenAPI Specification:
  https://spec.openapis.org/oas/latest.html

The machine-readable source of truth is
`scripts/experiments/eal-final-protocol.json`.

## Pre-execution harness alignment

On 2026-09-18, before final correctness collection, the invalid-publish runner was aligned with the four frozen invalid-data classes. An additional schema-level `missing_required_field` case was removed. The API implementation, runtime image, and completed performance dataset were unchanged.

## Post-run classifier correction (2026-09-18)

The first valid-publication collection completed 100 successful HTTP and ledger operations, but the evaluation harness still classified the legacy `IntegrityReceipt/CID_ANCHOR` labels. The classifier was aligned with the implemented `PublishReceipt/PUBLISH` contract, and the preserved raw cases were reclassified without replaying any business operation. The API image and performance dataset were unchanged.
