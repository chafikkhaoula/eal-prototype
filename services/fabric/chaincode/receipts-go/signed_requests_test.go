package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"google.golang.org/protobuf/proto"
	"os"
	"testing"
	"time"
)

func signedFixture(t *testing.T) (*SmartContract, *contractapi.TransactionContext, *guardStub, *ecdsa.PrivateKey) {
	t.Helper()
	ctx, stub := guardContext(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	registry, _ := json.Marshal(actorRegistry{"EAL_ACTOR_REGISTRY_V1", []ActorRecord{{"operator", "Org1MSP", "Admin", base64.RawURLEncoding.EncodeToString(der), []string{"patient-test"}, true}}})
	published, _ := json.Marshal(Receipt{DocType: "PublishReceipt", ID: "published", PatientPseudoID: "patient-test", EventType: "PUBLISH", ValidationPassed: true, ResourceType: "Observation", BundleCID: "recorded-bundle", FileCID: "recorded-file"})
	stub.state[receiptKey("published")] = published
	return &SmartContract{registryJSON: string(registry)}, ctx, stub, key
}
func signCase(t *testing.T, key *ecdsa.PrivateKey, at time.Time, operation, id string, parameters interface{}) (string, string) {
	t.Helper()
	p, _ := json.Marshal(parameters)
	request := SignedRequest{"EAL_SIGNED_REQUEST_V1", "operator", operation, id, at.Add(-time.Second).Format(time.RFC3339Nano), at.Add(4 * time.Minute).Format(time.RFC3339Nano), "patient-test", "profile", p}
	data, _ := json.Marshal(request)
	return string(data), signBody(t, key, string(data))
}
func signBody(t *testing.T, key *ecdsa.PrivateKey, body string) string {
	t.Helper()
	h := sha256.Sum256([]byte(requestDomain + body))
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return base64.RawURLEncoding.EncodeToString(raw)
}
func applySigned(stub *guardStub) {
	for k, v := range stub.writes {
		stub.state[k] = append([]byte{}, v...)
	}
	stub.writes = map[string][]byte{}
}
func upsertParams() map[string]interface{} {
	return map[string]interface{}{"allowedOrgs": []string{"Org1MSP"}, "resourceTypes": []string{"Observation"}, "purpose": "TREATMENT", "enabled": true, "validFrom": "", "validUntil": "", "expectedVersion": 0}
}
func accessParams() map[string]interface{} {
	return map[string]interface{}{"publishReceiptId": "published", "targetPart": "bundle", "purpose": "TREATMENT"}
}

func TestSignedLifecycleAndPublicationBinding(t *testing.T) {
	contract, ctx, stub, key := signedFixture(t)
	for i, step := range []struct {
		operation string
		params    interface{}
		decision  string
	}{{"CONSENT_UPSERT", upsertParams(), "CREATED"}, {"ACCESS_EVALUATE", accessParams(), "GRANTED"}, {"CONSENT_REVOKE", map[string]int{"expectedVersion": 1}, "REVOKED"}, {"ACCESS_EVALUATE", accessParams(), "DENIED"}} {
		body, sig := signCase(t, key, stub.now, step.operation, fmt.Sprintf("request-%d", i), step.params)
		receipt, err := contract.SubmitSignedRequest(ctx, body, sig)
		if err != nil {
			t.Fatal(err)
		}
		if receipt.Decision != step.decision || receipt.SignedRequestJSON != body || receipt.ActorSignature != sig || receipt.ActorID != "operator" || receipt.ActorOrg != "Org1MSP" {
			t.Fatalf("binding differs: %+v", receipt)
		}
		if stub.writes["actor-request:"+receipt.ID] == nil || receipt.RegistrySHA256 == "" || receipt.ActorKeySHA256 == "" {
			t.Fatal("missing nonce or enrollment commitment")
		}
		if step.operation == "ACCESS_EVALUATE" && (receipt.PublishReceiptID != "published" || receipt.TargetCID != "recorded-bundle" || receipt.ResourceType != "Observation" || receipt.RequestOrg != "Org1MSP") {
			t.Fatal("published target not bound")
		}
		if step.operation != "ACCESS_EVALUATE" && len(stub.writes) != 4 {
			t.Fatal("policy, receipt, index and nonce must share one proposal")
		}
		applySigned(stub)
		if _, err := contract.SubmitSignedRequest(ctx, body, sig); err == nil || len(stub.writes) != 0 {
			t.Fatal("consumed request replay was not rejected without writes")
		}
	}
}
func TestSignedAttacksStageNoWrites(t *testing.T) {
	for _, name := range []string{"signature", "unknown actor", "disabled actor", "role", "scope", "org injection", "wrong patient", "wrong receipt type", "pending publication", "wrong part", "missing parameter", "null parameter", "expired", "duplicate JSON", "wrong key", "gateway origin"} {
		t.Run(name, func(t *testing.T) {
			contract, ctx, stub, key := signedFixture(t)
			putGuardPolicy(t, stub, nil)
			parameters := accessParams()
			at := stub.now
			switch name {
			case "org injection":
				parameters["requestOrg"] = "Org2MSP"
			case "pending publication":
				parameters["publishReceiptId"] = "pending-reference"
			case "wrong part":
				parameters["targetPart"] = "not-a-part"
			case "missing parameter":
				delete(parameters, "purpose")
			case "null parameter":
				parameters["purpose"] = nil
			case "expired":
				at = at.Add(-time.Hour)
			case "wrong patient", "wrong receipt type":
				var p Receipt
				json.Unmarshal(stub.state[receiptKey("published")], &p)
				if name == "wrong patient" {
					p.PatientPseudoID = "another"
				} else {
					p.DocType = "AccessReceipt"
				}
				stub.state[receiptKey("published")], _ = json.Marshal(p)
			case "unknown actor", "disabled actor", "role", "scope":
				var registry actorRegistry
				json.Unmarshal([]byte(contract.registryJSON), &registry)
				a := &registry.Actors[0]
				switch name {
				case "unknown actor":
					a.ActorID = "other"
				case "disabled actor":
					a.Enabled = false
				case "role":
					a.Role = "Clinician"
				case "scope":
					a.Patients = []string{"another"}
				}
				data, _ := json.Marshal(registry)
				contract.registryJSON = string(data)
			case "wrong key":
				key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			case "gateway origin":
				identity := configuredGatewayIdentity(t)
				identity.mspID = "OtherMSP"
				ctx.SetClientIdentity(identity)
			}
			body, sig := signCase(t, key, at, "ACCESS_EVALUATE", "attack", parameters)
			if name == "signature" {
				body += " "
			}
			if name == "duplicate JSON" {
				body = `{"schema":"duplicate",` + body[1:]
				sig = signBody(t, key, body)
			}
			if _, err := contract.SubmitSignedRequest(ctx, body, sig); err == nil || len(stub.writes) != 0 {
				t.Fatal("invalid signed request accepted or staged writes")
			}
		})
	}
}
func TestSignedConsentVersionConflictAndInvalidTypes(t *testing.T) {
	for _, name := range []string{"stale version", "null enabled", "reversed bounds", "empty organizations"} {
		t.Run(name, func(t *testing.T) {
			c, ctx, s, key := signedFixture(t)
			p := upsertParams()
			switch name {
			case "stale version":
				p["expectedVersion"] = 1
			case "null enabled":
				p["enabled"] = nil
			case "reversed bounds":
				p["validFrom"] = "2027-01-01T00:00:00Z"
				p["validUntil"] = "2026-01-01T00:00:00Z"
			case "empty organizations":
				p["allowedOrgs"] = []string{}
			}
			body, sig := signCase(t, key, s.now, "CONSENT_UPSERT", "invalid", p)
			if _, err := c.SubmitSignedRequest(ctx, body, sig); err == nil || len(s.writes) != 0 {
				t.Fatal("invalid mutation staged writes")
			}
		})
	}
}
func TestPublicUnsignedMethodsRemainClosed(t *testing.T) {
	c, ctx, s, _ := signedFixture(t)
	if _, err := c.EvaluateAccessAndCreateReceipt(ctx, "id", "patient-test", "Org1MSP", "Observation", "TREATMENT", "profile"); err == nil {
		t.Fatal("unsigned access bypass")
	}
	if _, err := c.UpsertConsentAndCreateReceipt(ctx, "id", "patient-test", `["Org1MSP"]`, `["Observation"]`, "TREATMENT", "true", "", "", "0", "profile"); err == nil {
		t.Fatal("unsigned upsert bypass")
	}
	if _, err := c.RevokeConsentAndCreateReceipt(ctx, "id", "patient-test", "1", "profile"); err == nil {
		t.Fatal("unsigned revoke bypass")
	}
	if len(s.writes) != 0 {
		t.Fatal("unsigned methods wrote state")
	}
}

func TestSignedRequestThroughFabricContractDispatcher(t *testing.T) {
	contract, _, stub, key := signedFixture(t)
	body, signature := signCase(t, key, stub.now, "CONSENT_UPSERT", "dispatched", upsertParams())
	creator, err := proto.Marshal(&msp.SerializedIdentity{Mspid: gatewayMSPID, IdBytes: []byte(gatewaySigningCertificatePEM)})
	if err != nil {
		t.Fatal(err)
	}
	stub.creator = creator
	stub.function = "SubmitSignedRequest"
	stub.parameters = []string{body, signature}
	cc, err := contractapi.NewChaincode(contract)
	if err != nil {
		t.Fatal(err)
	}
	response := cc.Invoke(stub)
	if response.Status != 200 {
		t.Fatalf("signed dispatch: %s", response.Message)
	}
	var receipt Receipt
	if err := json.Unmarshal(response.Payload, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Decision != "CREATED" || stub.writes["actor-request:"+receipt.ID] == nil {
		t.Fatal("dispatched transaction lost signed/atomic evidence")
	}
}
func TestWebCryptoUTF8SignatureInteroperatesWithGo(t *testing.T) {
	data, err := os.ReadFile("testdata/webcrypto_request.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Origin    string `json:"origin"`
		Public    string `json:"publicKeySPKI"`
		Body      string `json:"body"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	var request SignedRequest
	if err := json.Unmarshal([]byte(vector.Body), &request); err != nil {
		t.Fatal(err)
	}
	registry, _ := json.Marshal(actorRegistry{"EAL_ACTOR_REGISTRY_V1", []ActorRecord{{request.ActorID, "Org1MSP", "Requester", vector.Public, []string{request.PatientPseudoID}, true}}})
	ctx, stub := guardContext(t)
	stub.now = time.Date(2026, 11, 10, 12, 1, 0, 0, time.UTC)
	verified, _, _, err := (&SmartContract{registryJSON: string(registry)}).verifyActorRequest(ctx, vector.Body, vector.Signature)
	if err != nil || verified.PatientPseudoID != "p-interop-é" {
		t.Fatalf("WebCrypto interoperability: %v", err)
	}
}
