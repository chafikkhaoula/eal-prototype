package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"google.golang.org/protobuf/proto"
	"os"
	"reflect"
)

type CapturedBlock struct {
	Number uint64 `json:"number"`
	Data   string `json:"protobufBase64"`
}
type Capture struct {
	Schema     string                       `json:"schema"`
	Blocks     []CapturedBlock              `json:"blocks"`
	PeerBlocks map[string][]CapturedBlock   `json:"peerBlocks"`
	Exports    map[string][]json.RawMessage `json:"exports"`
}

func auditCapture(raw, registryBytes []byte, pin string) (*Reference, error) {
	var capture Capture
	var registry Registry
	if e := strictJSON(raw, &capture); e != nil {
		return nil, e
	}
	if e := strictJSON(registryBytes, &registry); e != nil {
		return nil, e
	}
	if capture.Schema != "EAL_LEDGER_WINDOW_V2" || registry.Schema != "EAL_ACTOR_REGISTRY_V1" || len(capture.Blocks) == 0 || len(capture.Blocks) > 5000 {
		return nil, fail("SCHEMA", "unsupported capture/registry")
	}
	if len(capture.PeerBlocks) != len(peers) || len(capture.Exports) != len(peers) {
		return nil, fail("PEER_CAPTURE", "seven named captures and exports required")
	}
	for _, name := range peers {
		blocks, ok := capture.PeerBlocks[name]
		if !ok || !reflect.DeepEqual(blocks, capture.Blocks) {
			return nil, fail("PEER_BLOCKS", "peer captures differ")
		}
	}
	ref := &Reference{SHA: digest(raw), First: capture.Blocks[0].Number, Last: capture.Blocks[len(capture.Blocks)-1].Number, BlockCount: len(capture.Blocks)}
	var previous []byte
	seenTx := map[string]bool{}
	for index, item := range capture.Blocks {
		blockBytes, e := base64.StdEncoding.DecodeString(item.Data)
		if e != nil {
			return nil, e
		}
		block := new(common.Block)
		if e := proto.Unmarshal(blockBytes, block); e != nil {
			return nil, e
		}
		if block.Header == nil || block.Data == nil || block.Metadata == nil || len(block.Metadata.Metadata) <= int(common.BlockMetadataIndex_TRANSACTIONS_FILTER) {
			return nil, fail("BLOCK", "missing block components")
		}
		if block.Header.Number != item.Number || index > 0 && item.Number != capture.Blocks[index-1].Number+1 {
			return nil, fail("BLOCK_ORDER", "noncontiguous capture")
		}
		var data []byte
		for _, envelope := range block.Data.Data {
			data = append(data, envelope...)
		}
		if digest(data) != fmt.Sprintf("%x", block.Header.DataHash) {
			return nil, fail("BLOCK_DATA_HASH", "changed block data")
		}
		if index > 0 && !bytes.Equal(previous, block.Header.PreviousHash) {
			return nil, fail("BLOCK_HEADER_LINK", "changed header link")
		}
		previous, e = headerHash(block.Header)
		if e != nil {
			return nil, e
		}
		flags := block.Metadata.Metadata[common.BlockMetadataIndex_TRANSACTIONS_FILTER]
		if len(flags) != len(block.Data.Data) {
			return nil, fail("VALIDATION_FLAGS", "flag count differs")
		}
		for i, envelope := range block.Data.Data {
			record, count, e := decodeEnvelope(envelope, Position{item.Number, uint64(i)}, peer.TxValidationCode(flags[i]), pin)
			if e != nil {
				return nil, e
			}
			if seenTx[record.TxID] {
				return nil, fail("DUPLICATE_TX", "duplicate transaction")
			}
			seenTx[record.TxID] = true
			ref.Records = append(ref.Records, record)
			ref.Signatures += count
			ref.EnvelopeSignatures++
		}
	}
	if e := replayV2(ref, registry, digest(registryBytes)); e != nil {
		return nil, e
	}
	for _, name := range peers {
		receipts, ok := capture.Exports[name]
		if !ok || len(receipts) != len(ref.Expected) {
			return nil, fail("EXPORT_COMPLETENESS", "count differs for %s", name)
		}
		seen := map[string]bool{}
		for _, rawReceipt := range receipts {
			var receipt Receipt
			if e := strictJSON(rawReceipt, &receipt); e != nil {
				return nil, e
			}
			expected, ok := ref.Expected[receipt.ID]
			if !ok || seen[receipt.ID] {
				return nil, fail("EXPORT_RECEIPT", "extra/duplicate receipt")
			}
			seen[receipt.ID] = true
			actual, e := jsonValue(rawReceipt)
			if e != nil {
				return nil, e
			}
			want, e := jsonValue(expected)
			if e != nil {
				return nil, e
			}
			if !reflect.DeepEqual(actual, want) {
				return nil, fail("EXPORT_RECEIPT", "export differs from signed transaction write")
			}
		}
	}
	ref.Captures = len(capture.Blocks) * len(peers)
	ref.HeaderLinks = len(capture.Blocks) - 1
	return ref, nil
}
func boundedRead(path string, limit int64) ([]byte, error) {
	info, e := os.Stat(path)
	if e != nil {
		return nil, e
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("input size limit exceeded")
	}
	return os.ReadFile(path)
}
func main() {
	capture := flag.String("capture", "", "EAL_LEDGER_WINDOW_V2 JSON")
	anchor := flag.String("capture-sha256", "", "independently trusted capture SHA-256")
	registry := flag.String("registry", "", "operator-trusted public registry")
	registryAnchor := flag.String("registry-sha256", "", "independently trusted registry SHA-256")
	pin := flag.String("gateway-pin", gatewayPin, "reviewed gateway certificate fingerprint")
	output := flag.String("output", "", "new JSON report path")
	flag.Parse()
	if *capture == "" || *registry == "" || len(*anchor) != 64 || len(*registryAnchor) != 64 || len(*pin) != 64 || *output == "" {
		fmt.Fprintln(os.Stderr, "Supply capture, capture-sha256, registry, registry-sha256 and output")
		os.Exit(2)
	}
	raw, e := boundedRead(*capture, 64<<20)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	public, e := boundedRead(*registry, 1<<20)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	if digest(raw) != *anchor || digest(public) != *registryAnchor {
		fmt.Fprintln(os.Stderr, "Independent capture/registry anchor mismatch")
		os.Exit(2)
	}
	reference, e := auditCapture(raw, public, *pin)
	result, errorText := "PASS", ""
	if e != nil {
		result, errorText = "FAIL", e.Error()
	}
	report := map[string]any{"schema": "EAL_V2_AUDIT_REPORT", "result": result, "error": errorText, "reference": reference, "captureSHA256": *anchor, "registrySHA256": *registryAnchor,
		"scope": "Actor/target/policy binding, signature integrity, point-read MVCC consistency and exact writes/exports within an anchored window",
		"trustBoundary": []string{"Capture and registry digests must be established independently; local hashing alone does not authenticate evidence",
			"Captured validation flags are anchored; full MSP CA chains, revocation/configuration history and orderer signatures are not validated",
			"Endorser MSP labels do not independently prove membership or institutional governance",
			"Gateway clock, publication assertions and manual real-world identity enrollment remain trusted",
			"Matching seven named captures does not establish independent administration or off-chain data-release enforcement"}}
	data, _ := json.MarshalIndent(report, "", "  ")
	file, writeErr := os.OpenFile(*output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if writeErr != nil {
		fmt.Fprintln(os.Stderr, writeErr)
		os.Exit(2)
	}
	_, writeErr = file.Write(append(data, '\n'))
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		fmt.Fprintln(os.Stderr, "Report write failed")
		os.Exit(2)
	}
	fmt.Println("V2_AUDIT=" + result)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
