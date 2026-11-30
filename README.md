# E-Health Accountability Layer

EAL is a research prototype for reconstructing **which enrolled actor signed which request, for which published content, under which policy version, with which committed outcome**.

This branch implements signed evidence v2. Its coordinated activation target is `receipts` **1.11 / sequence 11**, provided the current deployed definition is still 1.10 / sequence 10. Source publication is not network activation. The default public actor registry is empty and signed writes fail closed until operator provisioning and upgrade.

| Workspace | Responsibility | Connection to evidence |
|---|---|---|
| Publish | Validate a Bundle, store content, record publication | A committed PublishReceipt fixes the patient, resource type and file/Bundle CID. |
| Consent | An enrolled authority signs a versioned policy mutation | Policy, predecessor/current snapshots, nonce and consent receipt are written atomically. |
| Access | An enrolled requester signs a selected publication and declared purpose | Institution comes from enrollment; resource/CID come from the publication; decision comes from the policy read. |
| Audit | Inspect explicit references, verify content and replay a captured history | Check actor intent, publication binding, policy version, signed native writes and export completeness. |

`GRANTED` is recorded policy evidence. The prototype does not implement protected off-chain data release. Enrollment, publication assertions and gateway time remain trust assumptions. Use synthetic data for the supplied demonstration protocol.

- [Protocol, invariants and limitations](docs/security/evidence-v2.md)
- [Run the anchored offline verifier](services/fabric/chaincode/receipts-go/cmd/evidence-verifier-anchored)
- [Activation and operator preflight](docs/security/evidence-v2-activation.md)
- [Evaluation and comparison protocol](docs/experiments/evidence-v2-protocol.md)
- [Validation record](docs/experiments/evidence-v2-validation.md)

## Development checks

Use Python 3.12, Node 24 and a Go toolchain compatible with the module. Keep environments outside the repository.

```bash
python3 -m venv ../eal-api-venv
../eal-api-venv/bin/pip install -r services/api/requirements.txt
PYTHONPATH=services/api:. ../eal-api-venv/bin/python -m unittest discover -s services/api/tests -v
go -C services/fabric/chaincode/receipts-go test -race -mod=vendor ./...
go -C services/fabric/chaincode/receipts-go vet -mod=vendor ./...
cd services/ui
npm ci --ignore-scripts
npm run build
npm run test:collector
```

For rendered browser regressions, start `npm run start -- --port 3100`, then run `npm run test:ui:signed` in another terminal. Install the pinned Playwright browser with `npx playwright install chromium`, or set `EAL_BROWSER_EXECUTABLE` to a local Chromium executable. The three tests use real rendered pages and WebCrypto with a stubbed API; they are not live Fabric experiments.

Benchmark is removed from the clinical workspaces. `/benchmark/run` is an Admin-only diagnostic for scoped publication or existing audit data. Consent/access measurements use `scripts/security/signed_client.py`, which signs locally, retains failures and journals each completed attempt. Historical collectors are explicitly gated because their unsigned protocol is incompatible with v2.

## Research positioning

EAL contributes an application-specific evidence protocol and a separately implemented replay profile on existing Fabric mechanisms. It does not introduce new consensus, MVCC or signature algorithms. History-preserving SQL can also provide atomicity and signed records; claims about blockchain's institutional value require independent administration and governance evidence, which a co-located prototype cannot establish.

Foundations: [Fabric transaction flow](https://hyperledger-fabric.readthedocs.io/en/release-2.5/txflow.html), [read/write validation](https://hyperledger-fabric.readthedocs.io/en/release-2.5/readwrite.html), [endorsement policies](https://hyperledger-fabric.readthedocs.io/en/release-2.5/endorsement-policies.html) and [WebCrypto ECDSA](https://www.w3.org/TR/2017/REC-WebCryptoAPI-20170126/#ecdsa).
