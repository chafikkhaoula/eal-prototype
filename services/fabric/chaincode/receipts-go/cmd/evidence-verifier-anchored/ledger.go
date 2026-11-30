package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/ledger/rwset"
	"github.com/hyperledger/fabric-protos-go-apiv2/ledger/rwset/kvrwset"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"google.golang.org/protobuf/proto"
	"math/big"
	"strings"
	"time"
)

func headerHash(h *common.BlockHeader) ([]byte, error) {
	// Fabric v2.5.16 protoutil.BlockHeaderBytes uses this ASN.1 field order.
	b, e := asn1.Marshal(struct {
		Number       *big.Int
		PreviousHash []byte
		DataHash     []byte
	}{new(big.Int).SetUint64(h.Number), h.PreviousHash, h.DataHash})
	if e != nil {
		return nil, e
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}
func certFromIdentity(raw []byte) (*x509.Certificate, string, error) {
	id := &msp.SerializedIdentity{}
	if e := proto.Unmarshal(raw, id); e != nil {
		return nil, "", e
	}
	p, _ := pem.Decode(id.IdBytes)
	if p == nil {
		return nil, "", fail("CERTIFICATE_PEM", "missing certificate PEM")
	}
	cert, e := x509.ParseCertificate(p.Bytes)
	return cert, id.Mspid, e
}

type txEvidence struct {
	creator, response  []byte
	payload, signature []byte
	endorsements       []*peer.Endorsement
	lifecycle          []*kvrwset.KVRead
	at                 time.Time
}

func decodeEnvelope(raw []byte, position Position, code peer.TxValidationCode, pin string) (*Record, int, error) {
	record, count, _, e := decodeEnvelopeEvidence(raw, position, code, pin)
	return record, count, e
}

func decodeEnvelopeEvidence(raw []byte, position Position, code peer.TxValidationCode, pin string) (*Record, int, *txEvidence, error) {
	ev := &txEvidence{}
	if code != peer.TxValidationCode_VALID && code != peer.TxValidationCode_MVCC_READ_CONFLICT {
		return nil, 0, nil, fail("UNSUPPORTED_VALIDATION_STATUS", "unsupported code %s", code)
	}
	env := &common.Envelope{}
	if e := proto.Unmarshal(raw, env); e != nil {
		return nil, 0, nil, e
	}
	payload := &common.Payload{}
	if e := proto.Unmarshal(env.Payload, payload); e != nil {
		return nil, 0, nil, e
	}
	if payload.Header == nil {
		return nil, 0, nil, fail("PAYLOAD_HEADER", "missing header")
	}
	ch := &common.ChannelHeader{}
	if e := proto.Unmarshal(payload.Header.ChannelHeader, ch); e != nil {
		return nil, 0, nil, e
	}
	sh := &common.SignatureHeader{}
	if e := proto.Unmarshal(payload.Header.SignatureHeader, sh); e != nil {
		return nil, 0, nil, e
	}
	if ch.ChannelId != "mychannel" || ch.Type != int32(common.HeaderType_ENDORSER_TRANSACTION) || ch.Timestamp == nil {
		return nil, 0, nil, fail("HEADER_SCOPE", "unsupported channel/type/timestamp")
	}
	if e := ch.Timestamp.CheckValid(); e != nil {
		return nil, 0, nil, e
	}
	if ch.TxId != digest(append(append([]byte{}, sh.Nonce...), sh.Creator...)) {
		return nil, 0, nil, fail("TX_ID_BINDING", "transaction ID does not bind nonce and creator")
	}
	cert, org, e := certFromIdentity(sh.Creator)
	if e != nil {
		return nil, 0, nil, e
	}
	if org != "Org1MSP" || digest(cert.Raw) != pin {
		return nil, 0, nil, fail("GATEWAY_IDENTITY", "gateway certificate pin/MSP differs")
	}
	if e = cert.CheckSignature(x509.ECDSAWithSHA256, env.Payload, env.Signature); e != nil {
		return nil, 0, nil, fail("ENVELOPE_SIGNATURE", "%v", e)
	}
	tx := &peer.Transaction{}
	if e = proto.Unmarshal(payload.Data, tx); e != nil {
		return nil, 0, nil, e
	}
	if len(tx.Actions) != 1 || !bytes.Equal(tx.Actions[0].Header, payload.Header.SignatureHeader) {
		return nil, 0, nil, fail("TRANSACTION_ACTION", "one matching action required")
	}
	cap := &peer.ChaincodeActionPayload{}
	if e = proto.Unmarshal(tx.Actions[0].Payload, cap); e != nil {
		return nil, 0, nil, e
	}
	cpp := &peer.ChaincodeProposalPayload{}
	if e = proto.Unmarshal(cap.ChaincodeProposalPayload, cpp); e != nil {
		return nil, 0, nil, e
	}
	if len(cpp.TransientMap) > 0 {
		return nil, 0, nil, fail("VISIBLE_TRANSIENT_MAP", "unexpected transient data")
	}
	invocation := &peer.ChaincodeInvocationSpec{}
	if e = proto.Unmarshal(cpp.Input, invocation); e != nil {
		return nil, 0, nil, e
	}
	if invocation.GetChaincodeSpec().GetChaincodeId().GetName() != "receipts" {
		return nil, 0, nil, fail("UNSUPPORTED_CHAINCODE", "window contains another chaincode")
	}
	args := []string{}
	for _, arg := range invocation.GetChaincodeSpec().GetInput().GetArgs() {
		args = append(args, string(arg))
	}
	if len(args) == 0 {
		return nil, 0, nil, fail("INVOCATION_ARGS", "function missing")
	}
	action := cap.Action
	if action == nil {
		return nil, 0, nil, fail("MISSING_ENDORSEMENTS", "endorsed action missing")
	}
	response := &peer.ProposalResponsePayload{}
	if e = proto.Unmarshal(action.ProposalResponsePayload, response); e != nil {
		return nil, 0, nil, e
	}
	h := sha256.New()
	h.Write(payload.Header.ChannelHeader)
	h.Write(payload.Header.SignatureHeader)
	h.Write(cap.ChaincodeProposalPayload)
	if !bytes.Equal(h.Sum(nil), response.ProposalHash) {
		return nil, 0, nil, fail("PROPOSAL_HASH", "Fabric GetProposalHash2 differs")
	}
	msps := map[string]bool{}
	for _, endorsement := range action.Endorsements {
		c, m, e := certFromIdentity(endorsement.Endorser)
		if e != nil {
			return nil, 0, nil, e
		}
		if e = c.CheckSignature(x509.ECDSAWithSHA256, append(append([]byte{}, action.ProposalResponsePayload...), endorsement.Endorser...), endorsement.Signature); e != nil {
			return nil, 0, nil, fail("ENDORSEMENT_SIGNATURE", "%v", e)
		}
		if msps[m] {
			return nil, 0, nil, fail("ENDORSEMENT_ORGANIZATIONS", "duplicate organization")
		}
		msps[m] = true
	}
	if len(msps) < 3 || len(msps) > 4 {
		return nil, 0, nil, fail("ENDORSEMENT_ORGANIZATIONS", "three distinct configured MSP labels required")
	}
	for m := range msps {
		if m != "Org1MSP" && m != "Org2MSP" && m != "Org3MSP" && m != "Org4MSP" {
			return nil, 0, nil, fail("ENDORSEMENT_MSP", "unknown MSP label")
		}
	}
	effect := &peer.ChaincodeAction{}
	if e = proto.Unmarshal(response.Extension, effect); e != nil {
		return nil, 0, nil, e
	}
	if effect.GetResponse().GetStatus() != 200 || effect.GetChaincodeId().GetName() != "receipts" || effect.GetChaincodeId().GetVersion() != "1.11" {
		return nil, 0, nil, fail("CHAINCODE_RESPONSE", "expected successful receipts 1.11 action")
	}
	sets := &rwset.TxReadWriteSet{}
	if e = proto.Unmarshal(effect.Results, sets); e != nil {
		return nil, 0, nil, e
	}
	var kv *kvrwset.KVRWSet
	for _, ns := range sets.NsRwset {
		if len(ns.CollectionHashedRwset) > 0 {
			return nil, 0, nil, fail("PRIVATE_COLLECTION", "unsupported collection")
		}
		if ns.Namespace != "receipts" {
			if ns.Namespace != "_lifecycle" {
				return nil, 0, nil, fail("RWSET_NAMESPACE", "unsupported namespace")
			}
			other := new(kvrwset.KVRWSet)
			if e := proto.Unmarshal(ns.Rwset, other); e != nil {
				return nil, 0, nil, e
			}
			ev.lifecycle = append(ev.lifecycle, other.Reads...)
			if len(other.Writes) > 0 || len(other.MetadataWrites) > 0 {
				return nil, 0, nil, fail("RWSET_NAMESPACE", "other namespace writes")
			}
		}
		if ns.Namespace == "receipts" {
			if kv != nil {
				return nil, 0, nil, fail("RWSET_NAMESPACE", "duplicate namespace")
			}
			kv = &kvrwset.KVRWSet{}
			if e = proto.Unmarshal(ns.Rwset, kv); e != nil {
				return nil, 0, nil, e
			}
		}
	}
	if kv == nil {
		return nil, 0, nil, fail("RWSET_NAMESPACE", "receipts namespace missing")
	}
	var rawReceipt []byte
	for _, write := range kv.Writes {
		if strings.HasPrefix(write.Key, "receipt:") {
			if write.IsDelete || rawReceipt != nil {
				return nil, 0, nil, fail("RECEIPT_WRITE", "one receipt write required")
			}
			rawReceipt = write.Value
		}
	}
	if rawReceipt == nil {
		return nil, 0, nil, fail("RECEIPT_WRITE", "missing receipt write")
	}
	r := Receipt{}
	if e = strictJSON(rawReceipt, &r); e != nil {
		return nil, 0, nil, e
	}
	if r.TxID != ch.TxId || r.IssuerMSP != org || r.IssuerSHA != pin || strings.TrimSpace(r.IssuerID) == "" {
		return nil, 0, nil, fail("RECEIPT_ORIGIN_BINDING", "receipt/header/issuer mismatch")
	}
	ev.payload, ev.signature = env.Payload, env.Signature
	ev.creator, ev.response, ev.endorsements, ev.at = sh.Creator, action.ProposalResponsePayload, action.Endorsements, ch.Timestamp.AsTime().UTC()
	return &Record{position, ch.TxId, code.String(), int32(code), args[0], args[1:], ch.Timestamp.AsTime().UTC(), r, append([]byte{}, rawReceipt...), kv}, len(action.Endorsements), ev, nil
}
