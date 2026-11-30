# Anchored evidence verifier

This command replays the same receipts as the [original verifier](../evidence-verifier). Before replay it checks the orderer's block signatures, the signers' channel membership, the committed endorsement policy and the boundaries of each transaction envelope. The first captured block must follow the block that committed the receipts definition. A successful report names the last block it covers.

Run from `services/fabric/chaincode/receipts-go`. Use the SHA-256 values recorded for the original inputs and the public signing certificate fingerprint for the gateway. The output file must not already exist.

```sh
go run -mod=vendor ./cmd/evidence-verifier-anchored \
  -capture "$CAPTURE" -capture-sha256 "$CAPTURE_SHA256" \
  -registry "$REGISTRY" -registry-sha256 "$REGISTRY_SHA256" \
  -gateway-pin "$GATEWAY_CERT_SHA256" \
  -config-block "$CONFIG_BLOCK" -config-block-sha256 "$CONFIG_SHA256" \
  -definition-block "$DEFINITION_BLOCK" -definition-block-sha256 "$DEFINITION_SHA256" \
  -genesis-block "$GENESIS_BLOCK" -genesis-block-sha256 "$GENESIS_SHA256" \
  -output report.json
```

The configuration and definition blocks are required. Supplying block zero also checks the configuration block's signature against the genesis policy. It does not replay intervening configuration changes. The verifier cannot establish who supplied a digest or whether the operator is independent of the source of the capture.

The study used blocks 0, 32342 and 58287 from one operator. The reference implementation is in the Path B v3 study archive (SHA-256 `7232705cf12f452f376550a38de0eb754f9989dc82b2d1ac93f97596018a72d9`). The five non-test Go files here retain its executable code. The study's captures and per-case outputs remain separate from the unit tests.

`testdata/orderer-block.json` contains one synthetic signed block and a public CA certificate. It exercises block signatures, channel membership and the parent link; it contains no patient records or private keys.
