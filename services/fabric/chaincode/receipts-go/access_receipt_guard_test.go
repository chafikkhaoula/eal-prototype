package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/cid"
	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// The stub records the simulated read/write set. It does not simulate peer
// endorsement, transaction ordering, commit validation or MVCC conflicts.
type guardStub struct {
	shim.ChaincodeStubInterface
	state      map[string][]byte
	reads      []string
	writes     map[string][]byte
	txID       string
	now        time.Time
	creator    []byte
	function   string
	parameters []string
}

func (s *guardStub) GetState(key string) ([]byte, error) {
	s.reads = append(s.reads, key)
	return s.state[key], nil
}

func (s *guardStub) PutState(key string, value []byte) error {
	s.writes[key] = append([]byte(nil), value...)
	return nil
}

func (s *guardStub) GetTxTimestamp() (*timestamppb.Timestamp, error) {
	return timestamppb.New(s.now), nil
}

func (s *guardStub) GetTxID() string { return s.txID }

func (s *guardStub) GetCreator() ([]byte, error) { return s.creator, nil }

func (s *guardStub) GetFunctionAndParameters() (string, []string) {
	return s.function, s.parameters
}

func (s *guardStub) CreateCompositeKey(kind string, attributes []string) (string, error) {
	return shim.CreateCompositeKey(kind, attributes)
}

type guardIdentity struct {
	cid.ClientIdentity
	mspID, id                    string
	certificate                  *x509.Certificate
	mspError, idError, certError error
}

func (i *guardIdentity) GetMSPID() (string, error) { return i.mspID, i.mspError }
func (i *guardIdentity) GetID() (string, error)    { return i.id, i.idError }
func (i *guardIdentity) GetX509Certificate() (*x509.Certificate, error) {
	return i.certificate, i.certError
}

func configuredGatewayIdentity(t *testing.T) *guardIdentity {
	t.Helper()
	block, _ := pem.Decode([]byte(gatewaySigningCertificatePEM))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("configure the gateway public signing certificate before running tests")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if gatewayMSPID == "" || fmt.Sprintf("%x", sha256.Sum256(certificate.Raw)) != gatewayCertificateSHA256 {
		t.Fatal("gateway binding and public certificate disagree")
	}
	return &guardIdentity{mspID: gatewayMSPID, id: "gateway-client-id", certificate: certificate}
}

func guardContext(t *testing.T) (*contractapi.TransactionContext, *guardStub) {
	t.Helper()
	stub := &guardStub{
		state: map[string][]byte{}, writes: map[string][]byte{},
		txID: "transaction-from-stub", now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
	}
	ctx := new(contractapi.TransactionContext)
	ctx.SetStub(stub)
	ctx.SetClientIdentity(configuredGatewayIdentity(t))
	return ctx, stub
}

func putGuardPolicy(t *testing.T, stub *guardStub, mutate func(*ConsentPolicy)) *ConsentPolicy {
	t.Helper()
	policy := validConsentPolicyForTest()
	if mutate != nil {
		mutate(policy)
	}
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	stub.state[consentKey(policy.PatientPseudoID)] = data
	return policy
}

func callGenericReceipt(contract *SmartContract, ctx contractapi.TransactionContextInterface, event, decision string) error {
	return contract.CreateReceipt(ctx, "receipt-test", "patient-test", event,
		"bafy-synthetic-cid", "", decision, "Org1MSP", "Observation", "TREATMENT",
		"777", "profile-test", "true", "2026-06-01T12:00:00Z")
}

func TestGatewayPolicyConfigured(t *testing.T) { configuredGatewayIdentity(t) }

func TestManualAccessReceiptsRejectedEvenForGateway(t *testing.T) {
	for _, input := range []struct{ event, decision string }{
		{"ACCESS_GRANTED", "GRANTED"}, {"ACCESS_DENIED", "DENIED"},
		{"ACCESS_GRANTED", "DENIED"}, {"ACCESS_DENIED", "GRANTED"},
		{"PUBLISH", "GRANTED"}, {"PUBLISH", "DENIED"},
	} {
		t.Run(input.event+"/"+input.decision, func(t *testing.T) {
			ctx, stub := guardContext(t)
			err := callGenericReceipt(new(SmartContract), ctx, input.event, input.decision)
			if err == nil || !strings.Contains(err.Error(), "require EvaluateAccessAndCreateReceipt") {
				t.Fatalf("manual access must fail, got %v", err)
			}
			if len(stub.reads) != 0 || len(stub.writes) != 0 {
				t.Fatal("manual access must fail before reading or writing ledger state")
			}
		})
	}
}

func TestGatewayIdentityFailuresAreClosed(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*guardIdentity)
	}{
		{"different MSP with same certificate", func(i *guardIdentity) { i.mspID += "-other" }},
		{"different certificate in allowed MSP", func(i *guardIdentity) { i.certificate = &x509.Certificate{Raw: []byte("another certificate")} }},
		{"MSP lookup error", func(i *guardIdentity) { i.mspError = errors.New("MSP unavailable") }},
		{"certificate lookup error", func(i *guardIdentity) { i.certError = errors.New("certificate unavailable") }},
		{"non-X509 identity", func(i *guardIdentity) { i.certificate = nil }},
		{"empty certificate", func(i *guardIdentity) { i.certificate = &x509.Certificate{} }},
		{"client ID lookup error", func(i *guardIdentity) { i.idError = errors.New("ID unavailable") }},
		{"empty client ID", func(i *guardIdentity) { i.id = " " }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			ctx, stub := guardContext(t)
			identity := configuredGatewayIdentity(t)
			test.mutate(identity)
			ctx.SetClientIdentity(identity)
			if _, err := new(SmartContract).evaluateAccessAndCreateReceipt(ctx,
				"receipt-test", "patient-test", "Org1MSP", "Observation", "TREATMENT", "profile-test"); err == nil {
				t.Fatal("untrusted identity accepted")
			}
			if len(stub.reads) != 0 || len(stub.writes) != 0 {
				t.Fatal("identity refusal must precede policy access and writes")
			}
		})
	}
	t.Run("missing identity", func(t *testing.T) {
		ctx, stub := guardContext(t)
		ctx.SetClientIdentity(nil)
		if _, err := requireGatewayWriter(ctx); err == nil {
			t.Fatal("missing identity accepted")
		}
		if len(stub.writes) != 0 {
			t.Fatal("unexpected write")
		}
	})
}

func TestAllWriteEntrypointsRequireGateway(t *testing.T) {
	contract := new(SmartContract)
	for _, name := range []string{"CreateReceipt", "CreateConsent", "UpdateConsent", "RevokeConsent", "EvaluateAccessAndCreateReceipt"} {
		t.Run(name, func(t *testing.T) {
			ctx, stub := guardContext(t)
			identity := configuredGatewayIdentity(t)
			identity.certificate = &x509.Certificate{Raw: []byte("untrusted signer")}
			ctx.SetClientIdentity(identity)
			var err error
			switch name {
			case "CreateReceipt":
				err = callGenericReceipt(contract, ctx, "PUBLISH", "")
			case "CreateConsent":
				_, err = contract.CreateConsent(ctx, "patient-test", `["Org1MSP"]`, `["Observation"]`, "TREATMENT", "true", "", "", "2026-06-01T12:00:00Z")
			case "UpdateConsent":
				_, err = contract.UpdateConsent(ctx, "patient-test", `["Org1MSP"]`, `["Observation"]`, "TREATMENT", "true", "", "", "2026-06-01T12:00:00Z")
			case "RevokeConsent":
				_, err = contract.RevokeConsent(ctx, "patient-test", "2026-06-01T12:00:00Z")
			case "EvaluateAccessAndCreateReceipt":
				_, err = contract.evaluateAccessAndCreateReceipt(ctx, "receipt-test", "patient-test", "Org1MSP", "Observation", "TREATMENT", "profile-test")
			}
			if err == nil || !strings.Contains(err.Error(), "certificate mismatch") {
				t.Fatalf("unguarded entrypoint: %v", err)
			}
			if len(stub.reads) != 0 || len(stub.writes) != 0 {
				t.Fatal("unauthorized ledger access")
			}
		})
	}
}

func TestEvaluatedAccessUsesLedgerPolicyAndAuthenticatedIssuer(t *testing.T) {
	for _, test := range []struct {
		name, requestOrg, decision, reason string
		disabled                           bool
	}{
		{"grant", "Org1MSP", "GRANTED", "Allowed by policy", false},
		{"deny different requested organization", "Org2MSP", "DENIED", "Requesting organization not allowed", false},
		{"deny revoked policy", "Org1MSP", "DENIED", "Policy disabled", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, stub := guardContext(t)
			policy := putGuardPolicy(t, stub, func(p *ConsentPolicy) { p.Enabled = !test.disabled })
			receipt, err := new(SmartContract).evaluateAccessAndCreateReceipt(ctx,
				"receipt-test", "patient-test", test.requestOrg, "Observation", "TREATMENT", "profile-test")
			if err != nil {
				t.Fatal(err)
			}
			wantEvent := "ACCESS_" + test.decision
			if receipt.Decision != test.decision || receipt.EventType != wantEvent || receipt.Reason != test.reason {
				t.Fatalf("unexpected decision: %+v", receipt)
			}
			if receipt.PolicyVersion != "7" || receipt.ValidFrom != policy.ValidFrom || receipt.ValidUntil != policy.ValidUntil {
				t.Fatal("ledger policy version or validity bounds were lost")
			}
			if receipt.RequestOrg != test.requestOrg || receipt.IssuerMSPID != gatewayMSPID ||
				receipt.IssuerID != "gateway-client-id" || receipt.IssuerCertSHA256 != gatewayCertificateSHA256 ||
				receipt.TxID != stub.txID || receipt.EvaluationMethod != "EvaluateAccessAndCreateReceipt" {
				t.Fatal("issuer provenance does not match the authenticated context")
			}
			if receipt.TxTimestamp != stub.now.Format(time.RFC3339Nano) {
				t.Fatal("timestamp must come from proposal context")
			}
			if !containsString(stub.reads, consentKey("patient-test")) {
				t.Fatal("policy not in simulated read set")
			}
			index, err := shim.CreateCompositeKey(patientTimelineIndex, []string{"patient-test", receipt.TxTimestamp, "receipt-test"})
			if err != nil {
				t.Fatal(err)
			}
			if len(stub.writes) != 2 || stub.writes[receiptKey("receipt-test")] == nil || stub.writes[index] == nil {
				t.Fatal("receipt and timeline index must share the simulated write set")
			}
			var stored Receipt
			if err := json.Unmarshal(stub.writes[receiptKey("receipt-test")], &stored); err != nil {
				t.Fatal(err)
			}
			if stored != *receipt {
				t.Fatal("returned receipt differs from proposed ledger value")
			}
		})
	}
}

func TestAccessErrorsDoNotWriteReceiptOrIndex(t *testing.T) {
	for _, name := range []string{"missing policy", "malformed policy", "duplicate receipt"} {
		t.Run(name, func(t *testing.T) {
			ctx, stub := guardContext(t)
			switch name {
			case "malformed policy":
				stub.state[consentKey("patient-test")] = []byte("not json")
			case "duplicate receipt":
				stub.state[receiptKey("receipt-test")] = []byte(`{"id":"receipt-test"}`)
			}
			_, err := new(SmartContract).evaluateAccessAndCreateReceipt(ctx, "receipt-test", "patient-test", "Org1MSP", "Observation", "TREATMENT", "profile-test")
			if err == nil || len(stub.writes) != 0 {
				t.Fatal("invalid request wrote to the ledger")
			}
		})
	}
}

func TestInternalAtomicAndPublishTransitionsRemainConsistent(t *testing.T) {
	contract := new(SmartContract)
	ctx, stub := guardContext(t)
	created, err := contract.upsertConsentAndCreateReceipt(ctx, "consent-created", "patient-test", `["Org1MSP"]`, `["Observation"]`, "TREATMENT", "true", "", "", "0", "profile-test")
	if err != nil || created.PolicyVersion != "1" {
		t.Fatalf("create failed: %v", err)
	}
	for k, v := range stub.writes {
		stub.state[k] = v
	}
	stub.writes = map[string][]byte{}
	updated, err := contract.upsertConsentAndCreateReceipt(ctx, "consent-updated", "patient-test", `["Org1MSP"]`, `["Observation"]`, "TREATMENT", "true", "", "", "1", "profile-test")
	if err != nil || updated.PolicyVersion != "2" {
		t.Fatalf("update failed: %v", err)
	}
	for k, v := range stub.writes {
		stub.state[k] = v
	}
	stub.writes = map[string][]byte{}
	revoked, err := contract.revokeConsentAndCreateReceipt(ctx, "consent-revoked", "patient-test", "2", "profile-test")
	if err != nil || revoked.Decision != "REVOKED" || revoked.PolicyVersion != "3" {
		t.Fatalf("revoke failed: %v", err)
	}
	if err := callGenericReceipt(contract, ctx, "PUBLISH", ""); err != nil {
		t.Fatal(err)
	}
	var receipt Receipt
	if err := json.Unmarshal(stub.writes[receiptKey("receipt-test")], &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.IssuerMSPID != gatewayMSPID || receipt.TxID != stub.txID || receipt.EvaluationMethod != "" {
		t.Fatal("publish provenance or access evaluation marker incorrect")
	}
}

func TestLegacyReceiptsRemainReadable(t *testing.T) {
	ctx, stub := guardContext(t)
	stub.state[receiptKey("legacy")] = []byte(`{"docType":"AccessReceipt","id":"legacy","eventType":"ACCESS_GRANTED","decision":"GRANTED"}`)
	receipt, err := new(SmartContract).ReadReceipt(ctx, "legacy")
	if err != nil || receipt.ID != "legacy" || receipt.IssuerID != "" || receipt.EvaluationMethod != "" {
		t.Fatalf("legacy record changed: %+v, %v", receipt, err)
	}
}

func TestGuardedContractMetadataBuilds(t *testing.T) {
	if _, err := contractapi.NewChaincode(new(SmartContract)); err != nil {
		t.Fatal(err)
	}
}

func TestGuardThroughFabricContractDispatcher(t *testing.T) {
	for _, test := range []struct {
		name, function, mspID string
		parameters            []string
		wantStatus            int32
	}{
		{"unsigned access rejected", "EvaluateAccessAndCreateReceipt", gatewayMSPID,
			[]string{"new-access", "patient-test", "Org1MSP", "Observation", "TREATMENT", "profile-test"}, 500},
		{"manual access", "CreateReceipt", gatewayMSPID,
			[]string{"manual-access", "patient-test", "ACCESS_GRANTED", "", "", "GRANTED", "Org1MSP", "Observation", "TREATMENT", "777", "profile-test", "true", "2099-01-01T00:00:00Z"}, 500},
		{"different MSP", "EvaluateAccessAndCreateReceipt", gatewayMSPID + "-other",
			[]string{"new-access", "patient-test", "Org1MSP", "Observation", "TREATMENT", "profile-test"}, 500},
		{"read old receipt", "ReadReceipt", gatewayMSPID,
			[]string{"legacy"}, 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, stub := guardContext(t)
			putGuardPolicy(t, stub, nil)
			stub.state[receiptKey("legacy")] = []byte(`{"docType":"AccessReceipt","id":"legacy","eventType":"ACCESS_GRANTED","decision":"GRANTED"}`)
			creator, err := proto.Marshal(&msp.SerializedIdentity{Mspid: test.mspID, IdBytes: []byte(gatewaySigningCertificatePEM)})
			if err != nil {
				t.Fatal(err)
			}
			stub.creator, stub.function, stub.parameters = creator, test.function, test.parameters
			chaincode, err := contractapi.NewChaincode(new(SmartContract))
			if err != nil {
				t.Fatal(err)
			}
			response := chaincode.Invoke(stub)
			if response.Status != test.wantStatus {
				t.Fatalf("got status %d: %s", response.Status, response.Message)
			}
			if test.wantStatus == 500 && len(stub.writes) != 0 {
				t.Fatal("refused dispatch wrote state")
			}
			if test.name == "evaluated access" {
				var receipt Receipt
				if err := json.Unmarshal(response.Payload, &receipt); err != nil {
					t.Fatal(err)
				}
				if receipt.Decision != "GRANTED" || receipt.IssuerCertSHA256 != gatewayCertificateSHA256 || receipt.IssuerID == "" {
					t.Fatalf("serialized creator provenance missing: %+v", receipt)
				}
			}
		})
	}
}
