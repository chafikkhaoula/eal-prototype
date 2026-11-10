# Evidence v2 validation record

Date: 2026-11-10. This records the recovered implementation, not the earlier interrupted work directory. Historical measurements remain labelled with their original source/deployed versions.

| Check | Observed local result | Boundary |
|---|---|---|
| Pinned API environment | 59 unittest methods passed | Current signed/authentication/content controls, durable queue/process-exit controls, upload controls and historical helper regressions. |
| Go contract and verifier | `go test -race -mod=vendor ./...` passed | Two packages; 127 contract and 18 verifier pass events, including parent tests/subtests. These are not independent live experiments. |
| Go static checks | `go vet -mod=vendor ./...` completed | Contract/verifier source. |
| WebCrypto interoperability | Node public UTF-8 vector accepted by Go and Python | P-256/SHA-256 raw P1363, including non-ASCII patient text. |
| UI production build | Passed | Next 16.2.11, React 19.2.8, Node 24.22.1; TypeScript checked. |
| Historical collector helpers | 16 passed | Test helpers only; the historical collector remains incompatible with signed v2. |
| Rendered signed workflows | Local execution blocked before browser launch | Chromium failed `socket() ... Operation not permitted`. Three tests are provided; no local browser pass is claimed. |
| Live Fabric activation/campaign | Not performed in this environment | Planned definition 1.11 / sequence 11, pending real deployment preflight and enrollment. |

Local API tests use Python 3.12.14 and exact direct requirements. Local Go checks use Go 1.24.4 obtained from the official archive and verified against its official SHA-256. CI is configured separately with Python 3.12, Go 1.26.x and Node 24. A configured workflow is not evidence that its checks have passed; consult the actual commit checks.

The API suite includes 22 retained historical atomic/helper methods using a test-only v1.10 router. Those methods do not validate the current public signed endpoints. The remaining methods exercise the new API, upload handling and SQLite behavior. External ledger/HAPI/IPFS boundaries are mocked in API unit tests.

The native verifier fixture generates six signed Fabric-format candidate envelopes locally: five valid and one MVCC-invalid, with 18 endorsement signatures. Its nine re-signed semantic controls and six export/window controls test rejection behavior. They are not new observations from the seven-peer deployment, a throughput dataset or a proof against all attacks.

The earlier checkpoint document records what happened before the work environment interruption. Current source, commands and commit checks supersede its publication status. No original benchmark archive, manuscript results or running service was replaced by this source publication.
