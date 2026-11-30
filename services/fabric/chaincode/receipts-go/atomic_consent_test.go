package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"google.golang.org/protobuf/proto"
)

type atomicTestStub struct {
	*guardStub
	failWrite, writeCalls int
}

func (s *atomicTestStub) PutState(key string, data []byte) error {
	s.writeCalls++
	if s.writeCalls == s.failWrite {
		return fmt.Errorf("injected write failure %d", s.failWrite)
	}
	return s.guardStub.PutState(key, data)
}

func copyAtomicState(state map[string][]byte) map[string][]byte {
	copy := map[string][]byte{}
	for k, v := range state {
		copy[k] = append([]byte(nil), v...)
	}
	return copy
}

func atomicInvoke(t *testing.T, committed map[string][]byte, function string, args []string, failWrite int) (*Receipt, *atomicTestStub, int32) {
	t.Helper()
	_, guard := guardContext(t)
	guard.state = copyAtomicState(committed)
	guard.function, guard.parameters = function, args
	guard.txID = fmt.Sprintf("%x", sha256.Sum256([]byte(function+strings.Join(args, "|")+fmt.Sprint(len(committed)))))
	guard.now = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	creator, err := proto.Marshal(&msp.SerializedIdentity{Mspid: gatewayMSPID, IdBytes: []byte(gatewaySigningCertificatePEM)})
	if err != nil {
		t.Fatal(err)
	}
	guard.creator = creator
	stub := &atomicTestStub{guardStub: guard, failWrite: failWrite}
	// Historical transition regressions call private helpers; public unsigned
	// entry points are exercised separately by signed boundary/dispatcher tests.
	ctx := new(contractapi.TransactionContext)
	ctx.SetStub(stub)
	ctx.SetClientIdentity(configuredGatewayIdentity(t))
	contract := new(SmartContract)
	var receipt *Receipt
	switch function {
	case "UpsertConsentAndCreateReceipt":
		receipt, err = contract.upsertConsentAndCreateReceipt(ctx, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7], args[8], args[9])
	case "RevokeConsentAndCreateReceipt":
		receipt, err = contract.revokeConsentAndCreateReceipt(ctx, args[0], args[1], args[2], args[3])
	case "CreateConsent":
		_, err = contract.CreateConsent(ctx, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7])
	case "UpdateConsent":
		_, err = contract.UpdateConsent(ctx, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7])
	case "RevokeConsent":
		_, err = contract.RevokeConsent(ctx, args[0], args[1])
	default:
		t.Fatalf("unexpected transition helper %s", function)
	}
	status := int32(200)
	if err != nil {
		status = 500
	}
	return receipt, stub, status
}

func atomicUpsertArgs(id, version string) []string {
	return []string{id, "atomic-patient", `["Org1MSP"]`, `["Observation"]`, "TREATMENT", "true", "", "", version, "profile-test"}
}

// A commit model is used only in these unit tests. Real Fabric validation, block
// signatures, endorsement and concurrent networking are tested separately live.
func applySuccessfulAtomicProposal(committed map[string][]byte, stub *atomicTestStub, status int32) {
	if status != 200 {
		return
	}
	for k, v := range stub.writes {
		committed[k] = append([]byte(nil), v...)
	}
}

func TestAtomicConsentCreateUpdateRevoke(t *testing.T) {
	state := map[string][]byte{}
	methods := []string{"UpsertConsentAndCreateReceipt", "UpsertConsentAndCreateReceipt", "RevokeConsentAndCreateReceipt"}
	inputs := [][]string{atomicUpsertArgs("create", "0"), atomicUpsertArgs("update", "1"), {"revoke", "atomic-patient", "2", "profile-test"}}
	previousHash := ""
	for i, method := range methods {
		receipt, stub, status := atomicInvoke(t, state, method, inputs[i], 0)
		if status != 200 {
			t.Fatalf("step %d failed", i)
		}
		if len(stub.writes) != 3 || stub.writes[consentKey("atomic-patient")] == nil || stub.writes[receiptKey(inputs[i][0])] == nil {
			t.Fatal("policy, receipt and timeline index must share one proposal write set")
		}
		if receipt.PolicySnapshotJSON != string(stub.writes[consentKey("atomic-patient")]) || receipt.PreviousPolicyHash != previousHash {
			t.Fatal("receipt snapshot/hash lineage does not match its policy")
		}
		if i > 0 && receipt.PreviousPolicySnapshotJSON != string(state[consentKey("atomic-patient")]) {
			t.Fatal("previous policy snapshot was not preserved")
		}
		expectedHash := fmt.Sprintf("%x", sha256.Sum256([]byte("EAL_CONSENT_POLICY_V1\n"+receipt.PolicySnapshotJSON)))
		if expectedHash != receipt.PolicyHash || receipt.TxID != stub.txID || receipt.IssuerCertSHA256 != gatewayCertificateSHA256 {
			t.Fatal("snapshot/issuer/transaction binding failed")
		}
		var policy ConsentPolicy
		if err := json.Unmarshal([]byte(receipt.PolicySnapshotJSON), &policy); err != nil {
			t.Fatal(err)
		}
		if policy.Version != i+1 || receipt.PolicyVersion != fmt.Sprint(i+1) || policy.UpdatedAt != receipt.TxTimestamp || (i == 2 && policy.Enabled) {
			t.Fatal("policy version, clock, or revocation inconsistent")
		}
		// GetState must continue returning the committed value after PutState.
		found, err := stub.GetState(consentKey("atomic-patient"))
		if err != nil || !reflect.DeepEqual(found, state[consentKey("atomic-patient")]) {
			t.Fatal("test stub must not offer read-your-writes")
		}
		previousHash = receipt.PolicyHash
		applySuccessfulAtomicProposal(state, stub, status)
	}
}

func TestAtomicWriteFailureDiscardsWholeProposedTransition(t *testing.T) {
	for _, method := range []string{"create", "update", "revoke"} {
		for write := 1; write <= 3; write++ {
			t.Run(fmt.Sprintf("%s/write-%d", method, write), func(t *testing.T) {
				state := map[string][]byte{}
				if method != "create" {
					_, s, status := atomicInvoke(t, state, "UpsertConsentAndCreateReceipt", atomicUpsertArgs("seed", "0"), 0)
					applySuccessfulAtomicProposal(state, s, status)
				}
				before := copyAtomicState(state)
				function, args := "UpsertConsentAndCreateReceipt", atomicUpsertArgs("failed", "0")
				if method == "update" {
					args = atomicUpsertArgs("failed", "1")
				}
				if method == "revoke" {
					function = "RevokeConsentAndCreateReceipt"
					args = []string{"failed", "atomic-patient", "1", "profile-test"}
				}
				receipt, stub, status := atomicInvoke(t, state, function, args, write)
				if status != 500 || receipt != nil {
					t.Fatal("failed staging must return a failed proposal")
				}
				if len(stub.writes) != write-1 {
					t.Fatal("fault injection did not exercise the intended write boundary")
				}
				applySuccessfulAtomicProposal(state, stub, status)
				if !reflect.DeepEqual(before, state) {
					t.Fatal("failed proposal committed a partial consent or receipt")
				}
			})
		}
	}
}

func TestAtomicLegacyConsentBypassesClosed(t *testing.T) {
	for _, function := range []string{"CreateConsent", "UpdateConsent", "RevokeConsent"} {
		t.Run(function, func(t *testing.T) {
			args := []string{"patient", `["Org1MSP"]`, `["Observation"]`, "TREATMENT", "true", "", "", "2026-11-02T12:00:00Z"}
			if function == "RevokeConsent" {
				args = []string{"patient", "2026-11-02T12:00:00Z"}
			}
			_, stub, status := atomicInvoke(t, map[string][]byte{}, function, args, 0)
			if status != 500 || len(stub.reads) != 0 || len(stub.writes) != 0 {
				t.Fatal("legacy method bypasses atomic consent receipt")
			}
		})
	}
	for _, event := range []string{"CONSENT_CREATE", "CONSENT_UPDATE", "CONSENT_REVOKE"} {
		t.Run(event, func(t *testing.T) {
			ctx, stub := guardContext(t)
			err := callGenericReceipt(new(SmartContract), ctx, event, "")
			if err == nil || !strings.Contains(err.Error(), "atomic consent") || len(stub.writes) != 0 {
				t.Fatal("manual consent receipt was accepted")
			}
		})
	}
	for _, decision := range []string{"CREATED", "UPDATED", "REVOKED"} {
		t.Run(decision, func(t *testing.T) {
			ctx, stub := guardContext(t)
			err := callGenericReceipt(new(SmartContract), ctx, "PUBLISH", decision)
			if err == nil || len(stub.writes) != 0 {
				t.Fatal("generic decision bypass accepted")
			}
		})
	}
}

func TestAtomicStaleVersionAndDuplicateReceiptRejected(t *testing.T) {
	state := map[string][]byte{}
	_, seed, status := atomicInvoke(t, state, "UpsertConsentAndCreateReceipt", atomicUpsertArgs("seed", "0"), 0)
	applySuccessfulAtomicProposal(state, seed, status)
	for _, version := range []string{"0", "2", "-1", "01", "+1", "1.0", "", "2147483647"} {
		t.Run("version-"+version, func(t *testing.T) {
			_, stub, status := atomicInvoke(t, state, "UpsertConsentAndCreateReceipt", atomicUpsertArgs("bad", version), 0)
			if status != 500 || len(stub.writes) != 0 {
				t.Fatal("invalid/stale expected version changed policy")
			}
		})
	}
	t.Run("existing receipt", func(t *testing.T) {
		_, stub, status := atomicInvoke(t, state, "UpsertConsentAndCreateReceipt", atomicUpsertArgs("seed", "1"), 0)
		if status != 500 || len(stub.writes) != 0 {
			t.Fatal("duplicate receipt changed policy")
		}
	})
	t.Run("revoke missing", func(t *testing.T) {
		_, stub, status := atomicInvoke(t, map[string][]byte{}, "RevokeConsentAndCreateReceipt", []string{"bad", "atomic-patient", "0", "profile-test"}, 0)
		if status != 500 || len(stub.writes) != 0 {
			t.Fatal("missing policy revoked")
		}
	})
	t.Run("revoke disabled", func(t *testing.T) {
		_, rev, status := atomicInvoke(t, state, "RevokeConsentAndCreateReceipt", []string{"rev", "atomic-patient", "1", "profile-test"}, 0)
		applySuccessfulAtomicProposal(state, rev, status)
		_, stub, status := atomicInvoke(t, state, "RevokeConsentAndCreateReceipt", []string{"bad", "atomic-patient", "2", "profile-test"}, 0)
		if status != 500 || len(stub.writes) != 0 {
			t.Fatal("already disabled policy changed")
		}
	})
}

func TestAtomicEntrypointsRequireGateway(t *testing.T) {
	for _, method := range []string{"upsert", "revoke"} {
		for _, identity := range []string{"MSP", "certificate"} {
			t.Run(method+"/"+identity, func(t *testing.T) {
				ctx, stub := guardContext(t)
				who := configuredGatewayIdentity(t)
				if identity == "MSP" {
					who.mspID = "Org2MSP"
				} else {
					who.certificate.Raw = []byte("another certificate")
				}
				ctx.SetClientIdentity(who)
				var err error
				if method == "upsert" {
					_, err = new(SmartContract).upsertConsentAndCreateReceipt(ctx, "id", "patient", `["Org1MSP"]`, `["Observation"]`, "TREATMENT", "true", "", "", "0", "profile")
				} else {
					_, err = new(SmartContract).revokeConsentAndCreateReceipt(ctx, "id", "patient", "1", "profile")
				}
				if err == nil || len(stub.reads) != 0 || len(stub.writes) != 0 {
					t.Fatal("atomic method lacks identity guard")
				}
			})
		}
	}
}

func TestAtomicInputErrorsDoNotStageWrites(t *testing.T) {
	for _, test := range []struct {
		name  string
		index int
		value string
	}{
		{"empty id", 0, ""}, {"empty patient", 1, ""}, {"invalid org JSON", 2, "{"}, {"null orgs", 2, "null"},
		{"empty org entry", 2, `[" "]`}, {"empty resources", 3, "[]"}, {"empty purpose", 4, ""},
		{"invalid enabled", 5, "yes"}, {"empty profile", 9, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := atomicUpsertArgs("bad", "0")
			args[test.index] = test.value
			_, stub, status := atomicInvoke(t, map[string][]byte{}, "UpsertConsentAndCreateReceipt", args, 0)
			if status != 500 || len(stub.writes) != 0 {
				t.Fatal("invalid input staged state")
			}
		})
	}
}

func TestAtomicCASPreventsOverwritingAnotherCommittedUpdate(t *testing.T) {
	state := map[string][]byte{}
	_, seed, status := atomicInvoke(t, state, "UpsertConsentAndCreateReceipt", atomicUpsertArgs("seed", "0"), 0)
	applySuccessfulAtomicProposal(state, seed, status)
	_, first, status := atomicInvoke(t, state, "UpsertConsentAndCreateReceipt", atomicUpsertArgs("first", "1"), 0)
	applySuccessfulAtomicProposal(state, first, status)
	before := copyAtomicState(state)
	_, second, status := atomicInvoke(t, state, "UpsertConsentAndCreateReceipt", atomicUpsertArgs("second", "1"), 0)
	applySuccessfulAtomicProposal(state, second, status)
	if status != 500 || !reflect.DeepEqual(before, state) {
		t.Fatal("stale client overwrote a newer policy")
	}
}

func TestAccessReceiptPreservesExactEvaluatedPolicySnapshot(t *testing.T) {
	ctx, stub := guardContext(t)
	policy := putGuardPolicy(t, stub, nil)
	receipt, err := new(SmartContract).evaluateAccessAndCreateReceipt(ctx, "access-snapshot", "patient-test", "Org1MSP", "Observation", "TREATMENT", "profile")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(policy)
	if receipt.PolicySnapshotJSON != string(data) || receipt.PolicyHash != fmt.Sprintf("%x", sha256.Sum256(append([]byte(consentSnapshotDomain), data...))) {
		t.Fatal("access receipt is not bound to the evaluated policy")
	}
	if receipt.MutationMethod != "" || receipt.PreviousPolicyHash != "" {
		t.Fatal("access evaluation incorrectly represents a consent mutation")
	}
}
