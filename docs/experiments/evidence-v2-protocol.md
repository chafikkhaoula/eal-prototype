# Evidence v2 evaluation protocol

## Claim and comparison

Evaluate whether the implementation binds enrolled actor intent, a particular published object, the policy actually read and the committed outcome into evidence that a separately implemented verifier can reconstruct. Existing Fabric MVCC/endorsement supplies the underlying ordering/validation mechanism; this is not a new consensus result.

Use a history-preserving, atomic SQL alternative with the same actor signatures, targets, policy predicates, version checks and evidence fields for functional comparison. A latest-policy-only system is an explicitly lossy ablation, not an adequate centralized baseline. SQL can also provide atomic mutation/receipt writes and signed records. Differences in institutional custody depend on separate administration, endorsement governance and independently trusted evidence anchors; the single-computer deployment does not measure those properties.

The isolated [SQLite functional reference](sql-reference-v2.md) implements preserved policy history, actor signatures, target binding, expected versions and atomic policy/receipt/nonce writes. Its archive replay is a functional gate using recorded timestamps and a seeded publication. It does not provide an online SQL/Fabric performance comparison or a new independent publication trial.

No superiority, scalability, clinical effectiveness, production security certification or publication acceptance is established by implementing these mechanisms. Feature-level related-work review must support any originality claim; adding Fabric, FHIR and IPFS together is not sufficient on its own.

## Version and evidence separation

- Freeze old UI/latency archives with their actual source/image/chaincode versions. Earlier 1.8/1.9/1.10 evidence does not become evidence for signed 1.11 after an upgrade.
- Keep unit tests, generated native-protobuf fixtures, rendered tests with a stubbed API and new live-network observations in distinct evidence categories.
- Record exact source commit/dirty diff, registry digest, gateway public pin, committed definition/sequence, endorsement policy, image digests, tool/browser versions, hardware/resources, network placement, dataset and timing boundary.
- Preserve failures, interrupted runs, transport uncertainty and protocol/setup errors. Define inclusion/exclusion before analysis; never collect until the error count becomes zero.

## Bounded live correctness matrix

Run these after matching source/registry/definition activation, using fresh synthetic patients and committed publications:

| Family | Conditions | Expected evidence |
|---|---|---|
| Signed lifecycle | Create, update, grant, revoke, post-revocation request | Correct actor, predecessor/current version/hash, target CID and committed decision. |
| Target binding | Another patient's publication, pending ID, absent file/Bundle part, wrong receipt type | Rejected without a valid access receipt for the substituted target. |
| Actor binding | Changed body/signature, wrong enrolled role/patient scope, unknown/disabled entry, requesting-institution injection | Rejection before a valid signed write; retain the actual API/proposal outcome. |
| Replay/version | Same nonce twice, concurrent identical nonce, stale expected policy version | At most one valid receipt per nonce; no overwritten newer policy. |
| Access/revoke order | Access first, revoke first, concurrent submission | Access-first can remain VALID; revoke-first stale grant is invalid; every fresh post-revoke evaluation is DENIED. |
| Export/content | Omission, duplication, altered target/policy/decision, invalid-candidate insertion, unavailable/substituted content | Explicit verifier/content failure with preserved raw evidence. |
| Uncertainty/recovery | Lost response; outbox process exit after claim; read-only reconciliation | Stable receipt reference and no automatic second broadcast of an unresolved request. |

For a bounded scheduling study, use ten repeats of each of the three access/revoke orders (30 trials), retaining both candidates, validation flags and a fresh post-revocation evaluation. Report the observed schedule distribution. Thirty successful trials do not prove universal security or a new MVCC algorithm. Capture all prerequisite publication/policy history in the audited window.

The [signed scheduling coordinator](signed-scheduling-v2.md) prepares both candidates against the same consent read version before broadcast. Its reviewed enrollment has one existing synthetic patient; setup and revoke advance that patient's policy from version 3 through version 63. Report these as stateful repeats, not independent patient samples. Its 120 planned transaction submissions include setup and fresh post-revocation evaluations; an orderer acknowledgement and an incomplete capture cannot substitute for native commit validation.

The included native verifier fixture contains six locally generated candidate envelopes (five valid, one MVCC-invalid); its controls are unit regressions, not this live campaign. Actor-proof failures normally produce no block transaction and must be recorded separately from ledger validation failures.

## Technical measurement

Keep clinical pages focused on the four workflows. Use client-side signing for consent/access; private actor keys must not be installed in a backend benchmark worker. The signed CLI supports explicit operation parameters and deterministic receipt references, rejects overwrite of old outputs, and journals completed attempts with fsync.

For access, select an existing committed publication and a stable policy. Predeclare expected GRANTED or DENIED. A compact optional performance design is 100 attempts per condition, clients 1/5/10, three separate repeats with a new login/output per repeat. Consent mutations require one explicitly versioned operation at a time; repeatedly incrementing one policy is a stateful workload, not independent identical requests.

Record request-to-parsed-response latency separately from login/key unlock/signing. The CLI uses that HTTP boundary; it is not a browser click-to-render measure or a consensus-only latency measure. Keep enqueue acknowledgement, Fabric commitment, content validation and post-submit reconciliation as distinct outcomes. Record warm-up/setup independently, actual wall time, failures/unknown outcomes and all raw observations. Do not infer distributed capacity from clients on the same host as all servers.

Report per-repeat medians/tail summaries and repeat variability with appropriate intervals. Do not manufacture precision by treating dependent observations from one stateful run as independent experimental replications. Tail estimates and subgroup failure rates must include their actual sample sizes and measurement limits.

For performance comparison, match payload bytes, validation/storage work, response/commit boundary, client concurrency, hardware placement and durability settings. An offline SQL replay establishes functional agreement, not a matched online performance comparison. Do not claim a speed improvement until such a comparison has been run and reviewed.

## Article update gate

Write results only after reviewing the raw archives, manifests, native transaction statuses and verifier outputs for the exact deployed revision. The existing manuscript's historical results remain unchanged by this source branch. Identity enrollment, gateway clock/publication trust, static registry rotation, partial cross-store effects, external evidence anchoring and lack of protected off-chain release belong in the limitations.

References: [Fabric transaction validation](https://hyperledger-fabric.readthedocs.io/en/release-2.5/txflow.html), [MVCC](https://hyperledger-fabric.readthedocs.io/en/release-2.5/readwrite.html), [SQLite atomic commit](https://sqlite.org/atomiccommit.html), [Scientific Reports referee guidance](https://www.nature.com/srep/guide-to-referees).
