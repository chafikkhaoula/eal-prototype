package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"google.golang.org/protobuf/proto"
)

func mustMarshal(t *testing.T, msg proto.Message) []byte {
	t.Helper()
	data, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func requireAuditCode(t *testing.T, err error, want string) {
	t.Helper()
	var got *auditError
	if !errors.As(err, &got) || got.Code != want {
		t.Fatalf("got %v; want %s", err, want)
	}
}

func TestLoadTrustRequiresBothPins(t *testing.T) {
	config, definition := []byte("config"), []byte("definition")
	mismatch := strings.Repeat("0", 64)
	tests := []struct {
		name string
		in   TrustInput
		code string
	}{
		{"no anchors", TrustInput{}, "ANCHOR_REQUIRED"},
		{"configuration digest missing", TrustInput{ConfigBlock: config}, "ANCHOR_REQUIRED"},
		{"configuration digest differs", TrustInput{ConfigBlock: config, ConfigSHA: mismatch}, "ANCHOR_DIGEST"},
		{"definition missing", TrustInput{ConfigBlock: config, ConfigSHA: digest(config)}, "ANCHOR_REQUIRED"},
		{"definition digest differs", TrustInput{
			ConfigBlock: config, ConfigSHA: digest(config),
			DefinitionBlock: definition, DefinitionSHA: mismatch,
		}, "ANCHOR_DIGEST"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			trust, err := loadTrust(tc.in)
			if trust != nil {
				t.Fatal("incomplete or mismatched pins yielded a trust context")
			}
			requireAuditCode(t, err, tc.code)
		})
	}
}

func requireSigners(t *testing.T, org string, role msp.MSPRole_MSPRoleType, n int32) policyFn {
	t.Helper()
	principal := &msp.MSPPrincipal{
		PrincipalClassification: msp.MSPPrincipal_ROLE,
		Principal:               mustMarshal(t, &msp.MSPRole{MspIdentifier: org, Role: role}),
	}
	rules := make([]*common.SignaturePolicy, n)
	for i := range rules {
		rules[i] = &common.SignaturePolicy{Type: &common.SignaturePolicy_SignedBy{SignedBy: 0}}
	}
	policy, err := signaturePolicy(&common.SignaturePolicyEnvelope{
		Identities: []*msp.MSPPrincipal{principal},
		Rule: &common.SignaturePolicy{Type: &common.SignaturePolicy_NOutOf_{
			NOutOf: &common.SignaturePolicy_NOutOf{N: n, Rules: rules},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestPolicyCountsDistinctEligibleSigners(t *testing.T) {
	needTwo := requireSigners(t, "FixtureMSP", msp.MSPRole_PEER, 2)
	a := &verifiedIdentity{mspID: "FixtureMSP", role: "peer", key: "a"}
	b := &verifiedIdentity{mspID: "FixtureMSP", role: "peer", key: "b"}
	client := &verifiedIdentity{mspID: "FixtureMSP", role: "client", key: "c"}
	otherOrg := &verifiedIdentity{mspID: "OtherMSP", role: "peer", key: "d"}
	for _, tc := range []struct {
		name string
		ids  []*verifiedIdentity
		want bool
	}{
		{"two peers", []*verifiedIdentity{a, b}, true},
		{"same peer twice", []*verifiedIdentity{a, a}, false},
		{"different role", []*verifiedIdentity{a, client}, false},
		{"different organization", []*verifiedIdentity{a, otherOrg}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := needTwo(tc.ids); got != tc.want {
				t.Fatalf("policy satisfied: got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSignedBlockCoverage(t *testing.T) {
	data, err := os.ReadFile("testdata/orderer-block.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		MSP, RootPEM string
		Parent       struct {
			Number                 uint64
			PreviousHash, DataHash []byte
		}
		ConfigIndex uint64
		Block       []byte
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	root := []byte(f.RootPEM)
	org, err := newOrg(mustMarshal(t, &msp.MSPConfig{Config: mustMarshal(t, &msp.FabricMSPConfig{
		Name: f.MSP, RootCerts: [][]byte{root},
		FabricNodeOus: &msp.FabricNodeOUs{Enable: true, OrdererOuIdentifier: &msp.FabricOUIdentifier{
			Certificate: root, OrganizationalUnitIdentifier: "orderer",
		}},
	})}))
	if err != nil {
		t.Fatal(err)
	}
	block, err := parseBlock(f.Block, "FIXTURE_BLOCK")
	if err != nil {
		t.Fatal(err)
	}
	policy := requireSigners(t, f.MSP, msp.MSPRole_ORDERER, 1)
	newTrust := func() *Trust {
		return &Trust{
			config: &channelTrust{
				number: f.ConfigIndex, orgs: map[string]*memberOrg{f.MSP: org},
				policies: map[string]policyFn{"/Channel/Orderer/BlockValidation": policy},
			},
			definition: &definition{number: f.Parent.Number, header: &common.BlockHeader{
				Number: f.Parent.Number, PreviousHash: f.Parent.PreviousHash, DataHash: f.Parent.DataHash,
			}},
			summary: &TrustSummary{},
		}
	}
	t.Run("pinned parent and channel", func(t *testing.T) {
		trust := newTrust()
		if err := trust.checkBlock(block, true); err != nil {
			t.Fatal(err)
		}
		s := trust.summary
		if s.FirstBlockCovered != 101 || s.LastBlockCovered != 101 || s.OrdererSignedBlocks != 1 || s.WellFormedEnvelopes != 1 {
			t.Fatalf("unexpected coverage: %+v", s)
		}
	})
	t.Run("other configuration epoch", func(t *testing.T) {
		trust := newTrust()
		trust.config.number++
		requireAuditCode(t, trust.checkBlock(block, true), "CONFIG_EPOCH")
	})
	t.Run("other parent", func(t *testing.T) {
		trust := newTrust()
		trust.definition.header.DataHash = []byte("different parent")
		requireAuditCode(t, trust.checkBlock(block, true), "DEFINITION_LINK")
	})
	t.Run("orderer absent from channel", func(t *testing.T) {
		trust := newTrust()
		delete(trust.config.orgs, f.MSP)
		requireAuditCode(t, trust.checkBlock(block, true), "ORDERER_SIGNATURE")
	})
}
