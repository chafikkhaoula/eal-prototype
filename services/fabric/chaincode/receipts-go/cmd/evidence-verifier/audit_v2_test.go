package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/ledger/rwset"
	"github.com/hyperledger/fabric-protos-go-apiv2/ledger/rwset/kvrwset"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"math/big"
	"strings"
	"testing"
	"time"
)

// Native, locally generated crypto fixtures, not observations of a live Fabric network.
type nativeSigner struct {
	key         *ecdsa.PrivateKey
	identity    []byte
	certificate []byte
}

func marshal(t *testing.T, value proto.Message) []byte {
	t.Helper()
	data, e := proto.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	return data
}
func asJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	return data
}
func signer(t *testing.T, label string, serial int64) nativeSigner {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: label}, NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	identity := marshal(t, &msp.SerializedIdentity{Mspid: label, IdBytes: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})})
	return nativeSigner{key, identity, der}
}
func nativeSignature(t *testing.T, key *ecdsa.PrivateKey, data []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(data)
	signature, e := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if e != nil {
		t.Fatal(e)
	}
	return signature
}
func encodeEnvelope(t *testing.T, record *Record, gateway nativeSigner, endorsers []nativeSigner, nonce []byte) []byte {
	t.Helper()
	args := [][]byte{[]byte(record.Function)}
	for _, arg := range record.Args {
		args = append(args, []byte(arg))
	}
	invocation := marshal(t, &peer.ChaincodeInvocationSpec{ChaincodeSpec: &peer.ChaincodeSpec{ChaincodeId: &peer.ChaincodeID{Name: "receipts"}, Input: &peer.ChaincodeInput{Args: args}}})
	proposal := marshal(t, &peer.ChaincodeProposalPayload{Input: invocation})
	channelHeader := marshal(t, &common.ChannelHeader{Type: int32(common.HeaderType_ENDORSER_TRANSACTION), ChannelId: "mychannel", TxId: record.TxID, Timestamp: timestamppb.New(record.Timestamp)})
	signatureHeader := marshal(t, &common.SignatureHeader{Creator: gateway.identity, Nonce: nonce})
	kv := marshal(t, record.KV)
	sets := marshal(t, &rwset.TxReadWriteSet{NsRwset: []*rwset.NsReadWriteSet{{Namespace: "receipts", Rwset: kv}}})
	action := marshal(t, &peer.ChaincodeAction{Results: sets, ChaincodeId: &peer.ChaincodeID{Name: "receipts", Version: "1.11"}, Response: &peer.Response{Status: 200, Payload: []byte("response payload is not the authoritative receipt")}})
	hash := sha256.Sum256(append(append(append([]byte{}, channelHeader...), signatureHeader...), proposal...))
	response := marshal(t, &peer.ProposalResponsePayload{ProposalHash: hash[:], Extension: action})
	proofs := []*peer.Endorsement{}
	for _, endorser := range endorsers {
		message := append(append([]byte{}, response...), endorser.identity...)
		proofs = append(proofs, &peer.Endorsement{Endorser: endorser.identity, Signature: nativeSignature(t, endorser.key, message)})
	}
	payload := marshal(t, &peer.ChaincodeActionPayload{ChaincodeProposalPayload: proposal, Action: &peer.ChaincodeEndorsedAction{ProposalResponsePayload: response, Endorsements: proofs}})
	tx := marshal(t, &peer.Transaction{Actions: []*peer.TransactionAction{{Header: signatureHeader, Payload: payload}}})
	outer := marshal(t, &common.Payload{Header: &common.Header{ChannelHeader: channelHeader, SignatureHeader: signatureHeader}, Data: tx})
	return marshal(t, &common.Envelope{Payload: outer, Signature: nativeSignature(t, gateway.key, outer)})
}

func nativeFixture(t *testing.T, mutate func(int, *Record)) (Capture, []byte, string) {
	t.Helper()
	at := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	gateway := signer(t, "Org1MSP", 1)
	endorsers := []nativeSigner{signer(t, "Org1MSP", 2), signer(t, "Org2MSP", 3), signer(t, "Org3MSP", 4)}
	actorKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(&actorKey.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	registry := asJSON(t, Registry{"EAL_ACTOR_REGISTRY_V1", []Actor{{"operator", "org-A", "Admin", base64.RawURLEncoding.EncodeToString(der), []string{"fresh-patient"}, true}}})
	p1 := Policy{"consentPolicy", "fresh-patient", []string{"org-A"}, []string{"Observation"}, "treatment", true, "", "", 1, at.Format(time.RFC3339Nano)}
	p2 := p1
	p2.Enabled = false
	p2.Version = 2
	capture := Capture{Schema: "EAL_LEDGER_WINDOW_V2", PeerBlocks: map[string][]CapturedBlock{}, Exports: map[string][]json.RawMessage{}}
	exported := []json.RawMessage{}
	var previous []byte
	for index := 1; index <= 6; index++ {
		nonce := []byte(fmt.Sprintf("synthetic-nonce-%d", index))
		txid := digest(append(append([]byte{}, nonce...), gateway.identity...))
		r := Receipt{ID: "published", DocType: "PublishReceipt", Patient: "fresh-patient", Event: "PUBLISH", BundleCID: "recorded-bundle", FileCID: "recorded-file", Resource: "Observation", Purpose: "treatment", PolicyVersion: "0", Profile: "test-profile", Validation: true, Timestamp: at.Format(time.RFC3339Nano), TxID: txid, IssuerMSP: "Org1MSP", IssuerID: "fixture-gateway", IssuerSHA: digest(gateway.certificate)}
		record := &Record{Position: Position{uint64(index), 0}, TxID: txid, Timestamp: at, Status: "VALID", Function: "CreateReceipt", KV: &kvrwset.KVRWSet{}}
		if index == 1 {
			record.Args = []string{r.ID, r.Patient, r.Event, r.BundleCID, r.FileCID, r.Decision, r.Org, r.Resource, r.Purpose, r.PolicyVersion, r.Profile, "true", r.Timestamp}
			record.KV.Reads = []*kvrwset.KVRead{{Key: "receipt:published"}}
		} else {
			operation := "ACCESS_EVALUATE"
			parameters := any(AccessParameters{"published", "bundle", "treatment"})
			policy := p1
			if index == 2 {
				operation = "CONSENT_UPSERT"
				parameters = ConsentParameters{[]string{"org-A"}, []string{"Observation"}, "treatment", true, "", "", 0}
			}
			if index == 4 {
				operation = "CONSENT_REVOKE"
				parameters = RevokeParameters{1}
				policy = p2
			}
			if index == 6 {
				policy = p2
			}
			requestID := fmt.Sprintf("fixture-request-%d", index)
			body := string(asJSON(t, Intent{"EAL_SIGNED_REQUEST_V1", "operator", operation, requestID, at.Add(-time.Second).Format(time.RFC3339Nano), at.Add(4 * time.Minute).Format(time.RFC3339Nano), r.Patient, r.Profile, asJSON(t, parameters)}))
			sum := sha256.Sum256([]byte("EAL_SIGNED_REQUEST_V1\n" + body))
			sr, ss, e := ecdsa.Sign(rand.Reader, actorKey, sum[:])
			if e != nil {
				t.Fatal(e)
			}
			signature := make([]byte, 64)
			sr.FillBytes(signature[:32])
			ss.FillBytes(signature[32:])
			r.ID = "signed-" + digest([]byte("operator\x00"+requestID))
			r.BundleCID = ""
			r.FileCID = ""
			r.EvidenceVersion = "EAL_EVIDENCE_V2"
			r.ActorID = "operator"
			r.ActorOrg = "org-A"
			r.ActorRole = "Admin"
			r.ActorKeySHA256 = digest(der)
			r.RegistrySHA256 = digest(registry)
			r.RequestID = requestID
			r.SignedRequestJSON = body
			r.ActorSignature = base64.RawURLEncoding.EncodeToString(signature)
			r.Snapshot = string(asJSON(t, policy))
			r.Hash = digest([]byte(snapshotDomain + r.Snapshot))
			r.PolicyVersion = strconvText(policy.Version)
			record.Function = "SubmitSignedRequest"
			record.Args = []string{body, r.ActorSignature}
			policyRead := &kvrwset.KVRead{Key: "consent:fresh-patient"}
			if index != 2 {
				policyRead.Version = &kvrwset.Version{BlockNum: 2, TxNum: 0}
				if index == 6 {
					policyRead.Version.BlockNum = 4
				}
			}
			record.KV.Reads = []*kvrwset.KVRead{{Key: "receipt:" + r.ID}, {Key: "actor-request:" + r.ID}, policyRead}
			record.KV.Writes = []*kvrwset.KVWrite{{Key: "actor-request:" + r.ID, Value: []byte(digest([]byte(body)))}}
			if index == 2 || index == 4 {
				r.DocType = "ConsentReceipt"
				r.Event = "CONSENT_CREATE"
				r.Decision = "CREATED"
				r.Mutation = "SignedConsentUpsertV2"
				if index == 4 {
					r.Event = "CONSENT_REVOKE"
					r.Decision = "REVOKED"
					r.Mutation = "SignedConsentRevokeV2"
					r.Previous = string(asJSON(t, p1))
					r.PreviousHash = digest([]byte(snapshotDomain + r.Previous))
				}
				record.KV.Writes = append(record.KV.Writes, &kvrwset.KVWrite{Key: "consent:fresh-patient", Value: asJSON(t, policy)})
			} else {
				r.DocType = "AccessReceipt"
				r.Event = "ACCESS_GRANTED"
				r.Decision = "GRANTED"
				r.Reason = "Allowed by policy"
				r.Org = "org-A"
				r.Evaluation = "EvaluatePublishedAccessV2"
				r.PublishReceiptID = "published"
				r.TargetCID = "recorded-bundle"
				if index == 6 {
					r.Event = "ACCESS_DENIED"
					r.Decision = "DENIED"
					r.Reason = "Policy disabled"
				}
				record.KV.Reads = append(record.KV.Reads, &kvrwset.KVRead{Key: "receipt:published", Version: &kvrwset.Version{BlockNum: 1, TxNum: 0}})
			}
			if index == 5 {
				record.Code = int32(peer.TxValidationCode_MVCC_READ_CONFLICT)
				record.Status = "MVCC_READ_CONFLICT"
			}
		}
		record.Receipt = r
		if mutate != nil {
			mutate(index, record)
		}
		r = record.Receipt
		raw := asJSON(t, r)
		record.RawReceipt = raw
		record.KV.Writes = append(record.KV.Writes, &kvrwset.KVWrite{Key: "receipt:" + r.ID, Value: raw}, &kvrwset.KVWrite{Key: "\x00patient~ts~id\x00" + r.Patient + "\x00" + r.Timestamp + "\x00" + r.ID + "\x00", Value: []byte{0}})
		envelope := encodeEnvelope(t, record, gateway, endorsers, nonce)
		sum := sha256.Sum256(envelope)
		metadata := make([][]byte, int(common.BlockMetadataIndex_TRANSACTIONS_FILTER)+1)
		metadata[common.BlockMetadataIndex_TRANSACTIONS_FILTER] = []byte{byte(record.Code)}
		block := &common.Block{Header: &common.BlockHeader{Number: uint64(index), PreviousHash: previous, DataHash: sum[:]}, Data: &common.BlockData{Data: [][]byte{envelope}}, Metadata: &common.BlockMetadata{Metadata: metadata}}
		capture.Blocks = append(capture.Blocks, CapturedBlock{uint64(index), base64.StdEncoding.EncodeToString(marshal(t, block))})
		previous, e = headerHash(block.Header)
		if e != nil {
			t.Fatal(e)
		}
		if record.Code == 0 {
			exported = append(exported, raw)
		}
	}
	for _, name := range peers {
		capture.PeerBlocks[name] = capture.Blocks
		capture.Exports[name] = append([]json.RawMessage{}, exported...)
	}
	return capture, registry, digest(gateway.certificate)
}
func strconvText(value int) string { return fmt.Sprint(value) }

func TestNativeSignedHistoryReplay(t *testing.T) {
	capture, registry, pin := nativeFixture(t, nil)
	reference, e := auditCapture(asJSON(t, capture), registry, pin)
	if e != nil {
		t.Fatal(e)
	}
	if reference.Valid != 5 || reference.InvalidCount != 1 || reference.OracleChecks != 3 || reference.EnvelopeSignatures != 6 || reference.Signatures != 18 || reference.Patients != 1 {
		t.Fatalf("unexpected native replay: %+v", reference)
	}
}
func TestResignedNativeSemanticControls(t *testing.T) {
	for _, name := range []string{"actor signature", "target CID", "institution", "decision", "rehashed wrong snapshot", "nonce", "extra write", "missing publication read", "flipped validity"} {
		t.Run(name, func(t *testing.T) {
			capture, registry, pin := nativeFixture(t, func(index int, r *Record) {
				if name == "flipped validity" {
					if index == 5 {
						r.Code = 0
					}
					return
				}
				if index != 3 {
					return
				}
				switch name {
				case "actor signature":
					r.Receipt.ActorSignature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
					r.Args[1] = r.Receipt.ActorSignature
				case "target CID":
					r.Receipt.TargetCID = "substituted-content"
				case "institution":
					r.Receipt.ActorOrg = "org-B"
					r.Receipt.Org = "org-B"
				case "decision":
					r.Receipt.Decision = "DENIED"
					r.Receipt.Event = "ACCESS_DENIED"
				case "rehashed wrong snapshot":
					var p Policy
					json.Unmarshal([]byte(r.Receipt.Snapshot), &p)
					p.Enabled = false
					r.Receipt.Snapshot = string(asJSON(t, p))
					r.Receipt.Hash = digest([]byte(snapshotDomain + r.Receipt.Snapshot))
				case "nonce":
					r.KV.Writes[0].Value = []byte("forged")
				case "extra write":
					r.KV.Writes = append(r.KV.Writes, &kvrwset.KVWrite{Key: "unexpected-state", Value: []byte("injected")})
				case "missing publication read":
					r.KV.Reads = r.KV.Reads[:len(r.KV.Reads)-1]
				}
			})
			if _, e := auditCapture(asJSON(t, capture), registry, pin); e == nil {
				t.Fatal("re-signed bad fixture accepted")
			}
		})
	}
}
func TestExportAndWindowControls(t *testing.T) {
	for _, name := range []string{"missing", "duplicate", "invalid candidate inserted", "altered", "peer disagreement", "incomplete history"} {
		t.Run(name, func(t *testing.T) {
			capture, registry, pin := nativeFixture(t, nil)
			who := peers[0]
			switch name {
			case "missing":
				capture.Exports[who] = capture.Exports[who][1:]
			case "duplicate":
				capture.Exports[who][1] = capture.Exports[who][0]
			case "invalid candidate inserted":
				block := new(common.Block)
				raw, _ := base64.StdEncoding.DecodeString(capture.Blocks[4].Data)
				proto.Unmarshal(raw, block)
				record, _, e := decodeEnvelope(block.Data.Data[0], Position{5, 0}, peer.TxValidationCode_MVCC_READ_CONFLICT, pin)
				if e != nil {
					t.Fatal(e)
				}
				capture.Exports[who] = append(capture.Exports[who], record.RawReceipt)
			case "altered":
				var r Receipt
				json.Unmarshal(capture.Exports[who][2], &r)
				r.TargetCID = "altered"
				capture.Exports[who][2] = asJSON(t, r)
			case "peer disagreement":
				capture.PeerBlocks[who] = append([]CapturedBlock{}, capture.Blocks...)
				capture.PeerBlocks[who][0].Data = "altered"
			case "incomplete history":
				capture.Blocks = capture.Blocks[2:]
				for _, name := range peers {
					capture.PeerBlocks[name] = capture.Blocks
				}
			}
			_, e := auditCapture(asJSON(t, capture), registry, pin)
			if e == nil {
				t.Fatal("bad export/window accepted")
			}
			if name == "incomplete history" && !strings.Contains(e.Error(), "INCOMPLETE_WINDOW") {
				t.Fatalf("expected missing predecessor, got %v", e)
			}
		})
	}
}
