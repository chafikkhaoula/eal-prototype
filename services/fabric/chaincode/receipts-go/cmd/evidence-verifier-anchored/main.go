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

// The CLI loads channel anchors before replay; this wrapper preserves baseline replay.
func auditCapture(raw, registryBytes []byte, pin string) (*Reference, error) {
	return auditCaptureTrusted(raw, registryBytes, pin, nil)
}

func auditCaptureTrusted(raw, registryBytes []byte, pin string, trust *Trust) (*Reference, error) {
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
		if trust != nil {
			if e := trust.checkBlock(block, index == 0); e != nil {
				return nil, e
			}
		}
		for i, envelope := range block.Data.Data {
			record, count, ev, e := decodeEnvelopeEvidence(envelope, Position{item.Number, uint64(i)}, peer.TxValidationCode(flags[i]), pin)
			if e != nil {
				return nil, e
			}
			if trust != nil {
				if e := trust.checkTransaction(ev); e != nil {
					return nil, e
				}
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
	if trust != nil {
		trust.finish()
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
	configPath := flag.String("config-block", "", "channel configuration block named by the captured blocks (required)")
	configSHA := flag.String("config-block-sha256", "", "independently obtained SHA-256 of the configuration block (required)")
	definitionPath := flag.String("definition-block", "", "block that committed the receipts definition (required)")
	definitionSHA := flag.String("definition-block-sha256", "", "independently obtained SHA-256 of the definition block (required)")
	genesisPath := flag.String("genesis-block", "", "channel block 0 (optional; checks the configuration block signature)")
	genesisSHA := flag.String("genesis-block-sha256", "", "independently obtained SHA-256 of block 0")
	diagnostic := flag.Bool("diagnose-genesis-only", false, "report signer chaining to the genesis block; never a PASS")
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
	load := func(path string) []byte {
		if path == "" {
			return nil
		}
		data, e := boundedRead(path, 16<<20)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(2)
		}
		return data
	}
	in := TrustInput{ConfigBlock: load(*configPath), ConfigSHA: *configSHA, DefinitionBlock: load(*definitionPath), DefinitionSHA: *definitionSHA, GenesisBlock: load(*genesisPath), GenesisSHA: *genesisSHA}
	if *diagnostic {
		os.Exit(runDiagnostic(raw, in, *output))
	}
	trust, e := loadTrust(in)
	var reference *Reference
	var summary *TrustSummary
	if e == nil {
		reference, e = auditCaptureTrusted(raw, public, *pin, trust)
		summary = trust.summary
	}
	if e != nil {
		reference = nil
	}
	result, errorText := "PASS", ""
	if e != nil {
		result, errorText = "FAIL", e.Error()
	}
	report := map[string]any{"schema": "EAL_V2_ANCHORED_AUDIT_REPORT", "trust": summary, "result": result, "error": errorText, "reference": reference, "captureSHA256": *anchor, "registrySHA256": *registryAnchor,
		"scope": "Orderer-signed block order, channel membership, committed endorsement policy, actor/target/policy binding, point-read MVCC consistency and exact writes/exports, up to the last block covered",
		"trustBoundary": []string{"Capture and registry digests must be established independently; local hashing alone does not authenticate evidence",
			"Membership and policies come from one supplied configuration block; configuration updates inside the window and revocations recorded after it are not supported",
			"Validation flags are not signed by orderers; validity is recomputed for point reads and the committed endorsement policy, and other invalid codes are rejected",
			"Channel membership does not prove independent institutional governance; a holder of orderer, CA or actor keys can forge evidence",
			"Gateway clock, publication assertions and manual real-world identity enrollment remain trusted",
			"Matching seven named captures does not establish independent administration or off-chain data-release enforcement"}}
	if code := writeReport(*output, report); code != 0 {
		os.Exit(code)
	}
	fmt.Println("V2_ANCHORED_AUDIT=" + result)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println("LAST_BLOCK_COVERED=" + fmt.Sprint(summary.LastBlockCovered))
}

func writeReport(path string, report any) int {
	data, _ := json.MarshalIndent(report, "", "  ")
	file, writeErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if writeErr != nil {
		fmt.Fprintln(os.Stderr, writeErr)
		return 2
	}
	_, writeErr = file.Write(append(data, '\n'))
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		fmt.Fprintln(os.Stderr, "Report write failed")
		return 2
	}
	return 0
}

func runDiagnostic(raw []byte, in TrustInput, output string) int {
	if e := anchored(in.GenesisBlock, in.GenesisSHA, "genesis block"); e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 2
	}
	var capture Capture
	if e := strictJSON(raw, &capture); e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 2
	}
	blocks := []*common.Block{}
	for _, item := range capture.Blocks {
		data, e := base64.StdEncoding.DecodeString(item.Data)
		block := new(common.Block)
		if e != nil || proto.Unmarshal(data, block) != nil || block.Header == nil || block.Data == nil || block.Metadata == nil {
			fmt.Fprintln(os.Stderr, "BLOCK: unreadable block")
			return 2
		}
		blocks = append(blocks, block)
	}
	report, e := diagnose(blocks, in.GenesisBlock)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 2
	}
	report["schema"], report["captureSHA256"] = "EAL_V2_GENESIS_DIAGNOSTIC", digest(raw)
	fmt.Println("V2_DIAGNOSTIC_ONLY")
	return writeReport(output, report)
}
