package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"math/big"
	"sort"
	"strings"
	"time"
)

const (
	channelName      = "mychannel"
	chaincodeName    = "receipts"
	chaincodeVersion = "1.11"
	sequenceKey      = "namespaces/fields/receipts/Sequence"
	defaultPolicyRef = "/Channel/Application/Endorsement"
)

type TrustInput struct {
	ConfigBlock, DefinitionBlock, GenesisBlock []byte
	ConfigSHA, DefinitionSHA, GenesisSHA       string
}

type memberOrg struct {
	id                   string
	roots, intermediates *x509.CertPool
	nodeOUs              *msp.FabricNodeOUs
	crls                 []*x509.RevocationList
}

// One pinned configuration supplies the membership roots and policies for the entire window.
type channelTrust struct {
	number   uint64
	digest   string
	root     *common.ConfigGroup
	orgs     map[string]*memberOrg
	policies map[string]policyFn
}

type Trust struct {
	config     *channelTrust
	definition *definition
	summary    *TrustSummary
}

type TrustSummary struct {
	ConfigBlockNumber          uint64         `json:"configBlockNumber"`
	ConfigBlockSHA256          string         `json:"configBlockSHA256"`
	ConfigSignedUnderGenesis   string         `json:"configSignedUnderGenesis"`
	DefinitionBlockNumber      uint64         `json:"definitionBlockNumber"`
	DefinitionBlockSHA256      string         `json:"definitionBlockSHA256"`
	DefinitionSequence         int64          `json:"definitionSequence"`
	EndorsementPolicy          string         `json:"endorsementPolicy"`
	OrdererSignedBlocks        int            `json:"ordererSignedBlocks"`
	WellFormedEnvelopes        int            `json:"wellFormedEnvelopes"`
	PolicySatisfyingTx         int            `json:"endorsementPolicySatisfiedTransactions"`
	EndorserOrganizations      map[string]int `json:"endorserOrganizations"`
	FirstBlockCovered          uint64         `json:"firstBlockCovered"`
	LastBlockCovered           uint64         `json:"lastBlockCovered"`
	CoverageStatement          string         `json:"coverageStatement"`
	IndependenceOfAnchorDigest string         `json:"independenceOfAnchorDigests"`
}

type definition struct {
	number   uint64
	index    uint64
	header   *common.BlockHeader
	sequence int64
	ref      string
	policy   policyFn
}

type verifiedIdentity struct {
	mspID, role, key string
}

// Rebuild from the two permitted fields so unknown protobuf fields cannot survive re-encoding.
func wellFormed(raw []byte) error {
	env := &common.Envelope{}
	if e := proto.Unmarshal(raw, env); e != nil {
		return fail("ENVELOPE_NOT_CANONICAL", "%v", e)
	}
	again, e := proto.Marshal(&common.Envelope{Payload: env.Payload, Signature: env.Signature})
	if e != nil || len(env.Payload) == 0 || len(env.Signature) == 0 || !bytes.Equal(again, raw) {
		return fail("ENVELOPE_NOT_CANONICAL", "envelope bytes are not one canonical envelope")
	}
	return nil
}

func blockDataHash(block *common.Block) string {
	var data []byte
	for _, envelope := range block.Data.Data {
		data = append(data, envelope...)
	}
	return digest(data)
}

func parseBlock(raw []byte, code string) (*common.Block, error) {
	block := new(common.Block)
	if e := proto.Unmarshal(raw, block); e != nil {
		return nil, fail(code, "%v", e)
	}
	if block.Header == nil || block.Data == nil || block.Metadata == nil || len(block.Data.Data) == 0 {
		return nil, fail(code, "missing block components")
	}
	if blockDataHash(block) != fmt.Sprintf("%x", block.Header.DataHash) {
		return nil, fail(code, "data hash differs")
	}
	return block, nil
}

func anchored(raw []byte, want, what string) error {
	if len(raw) == 0 || len(want) != 64 {
		return fail("ANCHOR_REQUIRED", "%s and its independently obtained SHA-256 are required", what)
	}
	if digest(raw) != want {
		return fail("ANCHOR_DIGEST", "%s digest differs from the supplied SHA-256", what)
	}
	return nil
}

func newOrg(raw []byte) (*memberOrg, error) {
	config, fabric := &msp.MSPConfig{}, &msp.FabricMSPConfig{}
	if e := proto.Unmarshal(raw, config); e != nil {
		return nil, e
	}
	if config.Type != 0 {
		return nil, fail("CONFIG_MSP", "unsupported MSP type")
	}
	if e := proto.Unmarshal(config.Config, fabric); e != nil {
		return nil, e
	}
	org := &memberOrg{id: fabric.Name, roots: x509.NewCertPool(), intermediates: x509.NewCertPool(), nodeOUs: fabric.FabricNodeOus}
	if org.id == "" || len(fabric.RootCerts) == 0 {
		return nil, fail("CONFIG_MSP", "MSP has no name or root")
	}
	add := func(pool *x509.CertPool, list [][]byte) error {
		for _, p := range list {
			block, _ := pem.Decode(p)
			if block == nil {
				return fail("CONFIG_MSP", "bad CA PEM")
			}
			c, e := x509.ParseCertificate(block.Bytes)
			if e != nil || !c.IsCA {
				return fail("CONFIG_MSP", "bad CA certificate")
			}
			pool.AddCert(c)
		}
		return nil
	}
	if e := add(org.roots, fabric.RootCerts); e != nil {
		return nil, e
	}
	if e := add(org.intermediates, fabric.IntermediateCerts); e != nil {
		return nil, e
	}
	for _, p := range fabric.RevocationList {
		block, _ := pem.Decode(p)
		if block == nil {
			return nil, fail("CONFIG_MSP", "bad CRL PEM")
		}
		list, e := x509.ParseRevocationList(block.Bytes)
		if e != nil {
			return nil, fail("CONFIG_MSP", "bad CRL")
		}
		org.crls = append(org.crls, list)
	}
	return org, nil
}

// Fabric checks the chain at issuance; the signer must also be valid at the recorded time.
func (c *channelTrust) identity(raw []byte, at time.Time) (*x509.Certificate, *verifiedIdentity, error) {
	cert, id, e := certFromIdentity(raw)
	if e != nil {
		return nil, nil, fail("IDENTITY", "%v", e)
	}
	org := c.orgs[id]
	if org == nil {
		return nil, nil, fail("UNKNOWN_MSP", "%s is not in the channel configuration", id)
	}
	if cert.IsCA {
		return nil, nil, fail("UNTRUSTED_SIGNER", "CA certificate used as a signer")
	}
	chains, e := cert.Verify(x509.VerifyOptions{Roots: org.roots, Intermediates: org.intermediates, CurrentTime: cert.NotBefore.Add(time.Second), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if e != nil {
		return nil, nil, fail("UNTRUSTED_SIGNER", "%s certificate does not chain to the channel configuration: %v", id, e)
	}
	if at.Before(cert.NotBefore) || at.After(cert.NotAfter) {
		return nil, nil, fail("SIGNER_EXPIRED", "%s certificate not valid at the recorded time", id)
	}
	for _, list := range org.crls {
		if bytes.Equal(list.RawIssuer, cert.RawIssuer) {
			for _, entry := range list.RevokedCertificateEntries {
				if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
					return nil, nil, fail("SIGNER_REVOKED", "%s certificate is revoked by the channel configuration", id)
				}
			}
		}
	}
	role := ""
	if n := org.nodeOUs; n != nil && n.Enable {
		match := 0
		for name, ou := range map[string]*msp.FabricOUIdentifier{"client": n.ClientOuIdentifier, "peer": n.PeerOuIdentifier, "admin": n.AdminOuIdentifier, "orderer": n.OrdererOuIdentifier} {
			if ou == nil || ou.OrganizationalUnitIdentifier == "" {
				continue
			}
			for _, have := range cert.Subject.OrganizationalUnit {
				if have != ou.OrganizationalUnitIdentifier {
					continue
				}
				if len(ou.Certificate) > 0 && !chainContains(chains, ou.Certificate) {
					return nil, nil, fail("UNTRUSTED_SIGNER", "NodeOU issuer differs")
				}
				role = name
				match++
			}
		}
		if match != 1 {
			return nil, nil, fail("SIGNER_ROLE", "%s identity needs exactly one node role", id)
		}
	}
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, nil, fail("IDENTITY", "P-256 signer required")
	}
	return cert, &verifiedIdentity{id, role, id + digest(cert.Raw)}, nil
}

func chainContains(chains [][]*x509.Certificate, p []byte) bool {
	block, _ := pem.Decode(p)
	if block == nil {
		return false
	}
	for _, chain := range chains {
		for _, c := range chain[1:] {
			if bytes.Equal(c.Raw, block.Bytes) {
				return true
			}
		}
	}
	return false
}

func checkSignature(cert *x509.Certificate, message, signature []byte) error {
	var rs struct{ R, S *big.Int }
	rest, e := asn1.Unmarshal(signature, &rs)
	if e != nil || len(rest) != 0 {
		return fail("SIGNATURE", "malformed signature")
	}
	if rs.S.Cmp(new(big.Int).Rsh(elliptic.P256().Params().N, 1)) > 0 {
		return fail("SIGNATURE", "high-S signature")
	}
	sum := sha256.Sum256(message)
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(key, sum[:], signature) {
		return fail("SIGNATURE", "signature mismatch")
	}
	return nil
}

type policyFn func([]*verifiedIdentity) bool

func unique(ids []*verifiedIdentity) []*verifiedIdentity {
	seen, out := map[string]bool{}, []*verifiedIdentity{}
	for _, id := range ids {
		if !seen[id.key] {
			seen[id.key] = true
			out = append(out, id)
		}
	}
	return out
}

// A signer can satisfy at most one principal in a signature policy.
func signaturePolicy(env *common.SignaturePolicyEnvelope) (policyFn, error) {
	type test func(*verifiedIdentity) bool
	principals := []test{}
	for _, p := range env.Identities {
		if p.PrincipalClassification != msp.MSPPrincipal_ROLE {
			return nil, fail("UNSUPPORTED_POLICY", "only role principals are supported")
		}
		role := &msp.MSPRole{}
		if e := proto.Unmarshal(p.Principal, role); e != nil {
			return nil, e
		}
		want := map[msp.MSPRole_MSPRoleType]string{msp.MSPRole_MEMBER: "", msp.MSPRole_ADMIN: "admin", msp.MSPRole_CLIENT: "client", msp.MSPRole_PEER: "peer", msp.MSPRole_ORDERER: "orderer"}
		name, ok := want[role.Role]
		if !ok {
			return nil, fail("UNSUPPORTED_POLICY", "unknown role")
		}
		id := role.MspIdentifier
		principals = append(principals, func(v *verifiedIdentity) bool { return v.mspID == id && (name == "" || v.role == name) })
	}
	var compile func(*common.SignaturePolicy, int) (func([]*verifiedIdentity, []bool) bool, error)
	compile = func(rule *common.SignaturePolicy, depth int) (func([]*verifiedIdentity, []bool) bool, error) {
		if rule == nil || depth > 20 {
			return nil, fail("UNSUPPORTED_POLICY", "empty or deep rule")
		}
		switch t := rule.Type.(type) {
		case *common.SignaturePolicy_SignedBy:
			if t.SignedBy < 0 || int(t.SignedBy) >= len(principals) {
				return nil, fail("UNSUPPORTED_POLICY", "principal index")
			}
			ok := principals[t.SignedBy]
			return func(ids []*verifiedIdentity, used []bool) bool {
				for i, id := range ids {
					if !used[i] && ok(id) {
						used[i] = true
						return true
					}
				}
				return false
			}, nil
		case *common.SignaturePolicy_NOutOf_:
			subs := []func([]*verifiedIdentity, []bool) bool{}
			for _, r := range t.NOutOf.Rules {
				f, e := compile(r, depth+1)
				if e != nil {
					return nil, e
				}
				subs = append(subs, f)
			}
			n := int(t.NOutOf.N)
			if n < 1 || n > len(subs) {
				return nil, fail("UNSUPPORTED_POLICY", "threshold")
			}
			return func(ids []*verifiedIdentity, used []bool) bool {
				count := 0
				for _, f := range subs {
					trial := append([]bool{}, used...)
					if f(ids, trial) {
						count++
						copy(used, trial)
					}
				}
				return count >= n
			}, nil
		}
		return nil, fail("UNSUPPORTED_POLICY", "unknown rule")
	}
	f, e := compile(env.Rule, 0)
	if e != nil {
		return nil, e
	}
	return func(ids []*verifiedIdentity) bool { ids = unique(ids); return f(ids, make([]bool, len(ids))) }, nil
}

func groupPolicy(group *common.ConfigGroup, name string, depth int) (policyFn, error) {
	if group == nil || depth > 10 {
		return nil, fail("CONFIG_POLICY", "missing group for %s", name)
	}
	item := group.Policies[name]
	if item == nil || item.Policy == nil {
		return nil, fail("CONFIG_POLICY", "policy %s is absent", name)
	}
	switch item.Policy.Type {
	case int32(common.Policy_SIGNATURE):
		env := &common.SignaturePolicyEnvelope{}
		if e := proto.Unmarshal(item.Policy.Value, env); e != nil {
			return nil, e
		}
		return signaturePolicy(env)
	case int32(common.Policy_IMPLICIT_META):
		meta := &common.ImplicitMetaPolicy{}
		if e := proto.Unmarshal(item.Policy.Value, meta); e != nil {
			return nil, e
		}
		subs := []policyFn{}
		for _, child := range group.Groups {
			f, e := groupPolicy(child, meta.SubPolicy, depth+1)
			if e != nil {
				return nil, e
			}
			subs = append(subs, f)
		}
		if len(subs) == 0 {
			return nil, fail("CONFIG_POLICY", "implicit policy without organizations")
		}
		need := map[common.ImplicitMetaPolicy_Rule]int{common.ImplicitMetaPolicy_ANY: 1, common.ImplicitMetaPolicy_ALL: len(subs), common.ImplicitMetaPolicy_MAJORITY: len(subs)/2 + 1}[meta.Rule]
		if need == 0 {
			return nil, fail("UNSUPPORTED_POLICY", "implicit rule")
		}
		return func(ids []*verifiedIdentity) bool {
			count := 0
			for _, f := range subs {
				if f(ids) {
					count++
				}
			}
			return count >= need
		}, nil
	}
	return nil, fail("UNSUPPORTED_POLICY", "policy type %d", item.Policy.Type)
}

func (c *channelTrust) policy(path string) (policyFn, error) {
	parts := strings.Split(path, "/")
	if len(parts) != 4 || parts[0] != "" || parts[1] != "Channel" {
		return nil, fail("CONFIG_POLICY", "unsupported policy path %s", path)
	}
	return groupPolicy(c.root.Groups[parts[2]], parts[3], 0)
}

func loadConfig(raw []byte) (*channelTrust, *common.Block, error) {
	block, e := parseBlock(raw, "CONFIG_BLOCK")
	if e != nil {
		return nil, nil, e
	}
	if len(block.Data.Data) != 1 {
		return nil, nil, fail("CONFIG_BLOCK", "one configuration transaction required")
	}
	env, payload, header, config := &common.Envelope{}, &common.Payload{}, &common.ChannelHeader{}, &common.ConfigEnvelope{}
	if e := proto.Unmarshal(block.Data.Data[0], env); e != nil {
		return nil, nil, e
	}
	if e := proto.Unmarshal(env.Payload, payload); e != nil || payload.Header == nil {
		return nil, nil, fail("CONFIG_BLOCK", "missing header")
	}
	if e := proto.Unmarshal(payload.Header.ChannelHeader, header); e != nil {
		return nil, nil, e
	}
	if header.Type != int32(common.HeaderType_CONFIG) || header.ChannelId != channelName {
		return nil, nil, fail("CONFIG_BLOCK", "not a %s configuration block", channelName)
	}
	if e := proto.Unmarshal(payload.Data, config); e != nil {
		return nil, nil, e
	}
	root := config.GetConfig().GetChannelGroup()
	if root == nil || root.Groups["Application"] == nil || root.Groups["Orderer"] == nil {
		return nil, nil, fail("CONFIG_BLOCK", "application or orderer group missing")
	}
	c := &channelTrust{number: block.Header.Number, digest: digest(raw), root: root, orgs: map[string]*memberOrg{}, policies: map[string]policyFn{}}
	for _, section := range []string{"Application", "Orderer"} {
		for _, group := range root.Groups[section].Groups {
			value := group.Values["MSP"]
			if value == nil {
				return nil, nil, fail("CONFIG_MSP", "organization without MSP")
			}
			org, e := newOrg(value.Value)
			if e != nil {
				return nil, nil, e
			}
			if c.orgs[org.id] != nil {
				return nil, nil, fail("CONFIG_MSP", "duplicate MSP %s", org.id)
			}
			c.orgs[org.id] = org
		}
	}
	for _, path := range []string{"/Channel/Orderer/BlockValidation", "/Channel/Application/LifecycleEndorsement"} {
		f, e := c.policy(path)
		if e != nil {
			return nil, nil, e
		}
		c.policies[path] = f
	}
	return c, block, nil
}

// Read the last configuration index from the metadata covered by BlockValidation.
func (c *channelTrust) verifyBlockSignature(block *common.Block, at time.Time) (uint64, error) {
	if len(block.Metadata.Metadata) <= int(common.BlockMetadataIndex_SIGNATURES) || len(block.Metadata.Metadata[common.BlockMetadataIndex_SIGNATURES]) == 0 {
		return 0, fail("ORDERER_SIGNATURE_MISSING", "block %d", block.Header.Number)
	}
	meta, inner := &common.Metadata{}, &common.OrdererBlockMetadata{}
	if e := proto.Unmarshal(block.Metadata.Metadata[common.BlockMetadataIndex_SIGNATURES], meta); e != nil {
		return 0, fail("ORDERER_SIGNATURE", "%v", e)
	}
	if e := proto.Unmarshal(meta.Value, inner); e != nil || len(meta.Signatures) == 0 {
		return 0, fail("ORDERER_SIGNATURE_MISSING", "block %d", block.Header.Number)
	}
	header, e := asn1.Marshal(struct {
		Number       *big.Int
		PreviousHash []byte
		DataHash     []byte
	}{new(big.Int).SetUint64(block.Header.Number), block.Header.PreviousHash, block.Header.DataHash})
	if e != nil {
		return 0, e
	}
	ids := []*verifiedIdentity{}
	var last error
	for _, s := range meta.Signatures {
		sh := &common.SignatureHeader{}
		if e := proto.Unmarshal(s.SignatureHeader, sh); e != nil {
			last = e
			continue
		}
		cert, id, e := c.identity(sh.Creator, at)
		if e != nil {
			last = e
			continue
		}
		message := append(append(append([]byte{}, meta.Value...), s.SignatureHeader...), header...)
		if e := checkSignature(cert, message, s.Signature); e != nil {
			last = e
			continue
		}
		ids = append(ids, id)
	}
	if !c.policies["/Channel/Orderer/BlockValidation"](ids) {
		return 0, fail("ORDERER_SIGNATURE", "block %d does not satisfy BlockValidation: %v", block.Header.Number, last)
	}
	return inner.GetLastConfig().GetIndex(), nil
}

func envelopeTime(raw []byte) (time.Time, error) {
	env, payload, header := &common.Envelope{}, &common.Payload{}, &common.ChannelHeader{}
	if e := proto.Unmarshal(raw, env); e != nil {
		return time.Time{}, e
	}
	if e := proto.Unmarshal(env.Payload, payload); e != nil || payload.Header == nil {
		return time.Time{}, fail("PAYLOAD_HEADER", "missing header")
	}
	if e := proto.Unmarshal(payload.Header.ChannelHeader, header); e != nil || header.Timestamp == nil {
		return time.Time{}, fail("HEADER_SCOPE", "missing timestamp")
	}
	return header.Timestamp.AsTime().UTC(), nil
}

// These are the checked fields of lifecycle.CommitChaincodeDefinitionArgs.
type commitArguments struct {
	sequence                           int64
	name, version, endorser, validator string
	parameter, collections             []byte
}

func decodeCommit(raw []byte) (*commitArguments, error) {
	out := &commitArguments{}
	for len(raw) > 0 {
		number, kind, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return nil, fail("DEFINITION", "malformed arguments")
		}
		raw = raw[n:]
		switch kind {
		case protowire.VarintType:
			v, n := protowire.ConsumeVarint(raw)
			if n < 0 {
				return nil, fail("DEFINITION", "malformed arguments")
			}
			raw = raw[n:]
			if number == 1 {
				out.sequence = int64(v)
			}
		case protowire.BytesType:
			v, n := protowire.ConsumeBytes(raw)
			if n < 0 {
				return nil, fail("DEFINITION", "malformed arguments")
			}
			raw = raw[n:]
			switch number {
			case 2:
				out.name = string(v)
			case 3:
				out.version = string(v)
			case 4:
				out.endorser = string(v)
			case 5:
				out.validator = string(v)
			case 6:
				out.parameter = v
			case 7:
				out.collections = v
			}
		default:
			return nil, fail("DEFINITION", "unexpected field")
		}
	}
	return out, nil
}

func (c *channelTrust) loadDefinition(raw []byte) (*definition, error) {
	block, e := parseBlock(raw, "DEFINITION_BLOCK")
	if e != nil {
		return nil, e
	}
	for _, env := range block.Data.Data {
		if e := wellFormed(env); e != nil {
			return nil, e
		}
	}
	at, e := envelopeTime(block.Data.Data[0])
	if e != nil {
		return nil, e
	}
	index, e := c.verifyBlockSignature(block, at)
	if e != nil {
		return nil, e
	}
	if index != c.number {
		return nil, fail("CONFIG_EPOCH", "definition block names configuration %d, supplied %d", index, c.number)
	}
	if len(block.Metadata.Metadata) <= int(common.BlockMetadataIndex_TRANSACTIONS_FILTER) || len(block.Metadata.Metadata[common.BlockMetadataIndex_TRANSACTIONS_FILTER]) != len(block.Data.Data) {
		return nil, fail("DEFINITION", "validation flags missing")
	}
	flags := block.Metadata.Metadata[common.BlockMetadataIndex_TRANSACTIONS_FILTER]
	var found *definition
	for i, envelope := range block.Data.Data {
		args, ids, e := c.lifecycleCommit(envelope)
		if e != nil {
			return nil, e
		}
		if args == nil || args.name != chaincodeName || flags[i] != byte(peer.TxValidationCode_VALID) {
			continue
		}
		if found != nil {
			return nil, fail("DEFINITION", "more than one commit of %s", chaincodeName)
		}
		if !c.policies["/Channel/Application/LifecycleEndorsement"](ids) {
			return nil, fail("DEFINITION_ENDORSEMENT", "LifecycleEndorsement not satisfied")
		}
		d, e := c.newDefinition(args)
		if e != nil {
			return nil, e
		}
		d.number, d.index, d.header = block.Header.Number, uint64(i), block.Header
		found = d
	}
	if found == nil {
		return nil, fail("DEFINITION", "no valid commit of %s in the supplied block", chaincodeName)
	}
	return found, nil
}

func (c *channelTrust) newDefinition(args *commitArguments) (*definition, error) {
	// Empty plugin names and parameter mean Fabric's documented defaults.
	if args.version != chaincodeVersion || args.sequence < 1 || (args.endorser != "" && args.endorser != "escc") || (args.validator != "" && args.validator != "vscc") || len(args.collections) > 0 {
		return nil, fail("DEFINITION", "unexpected version, plugin or collections")
	}
	d := &definition{sequence: args.sequence, ref: defaultPolicyRef}
	if len(args.parameter) > 0 {
		app := &peer.ApplicationPolicy{}
		if e := proto.Unmarshal(args.parameter, app); e != nil {
			return nil, e
		}
		switch t := app.Type.(type) {
		case *peer.ApplicationPolicy_ChannelConfigPolicyReference:
			d.ref = t.ChannelConfigPolicyReference
		case *peer.ApplicationPolicy_SignaturePolicy:
			f, e := signaturePolicy(t.SignaturePolicy)
			if e != nil {
				return nil, e
			}
			d.ref, d.policy = "signature policy in the committed definition", f
		default:
			return nil, fail("UNSUPPORTED_POLICY", "validation parameter")
		}
	}
	if d.policy == nil {
		f, e := c.policy(d.ref)
		if e != nil {
			return nil, e
		}
		d.policy = f
	}
	return d, nil
}

func (c *channelTrust) lifecycleCommit(raw []byte) (*commitArguments, []*verifiedIdentity, error) {
	env, payload, ch, sh, tx := &common.Envelope{}, &common.Payload{}, &common.ChannelHeader{}, &common.SignatureHeader{}, &peer.Transaction{}
	if e := proto.Unmarshal(raw, env); e != nil {
		return nil, nil, e
	}
	if e := proto.Unmarshal(env.Payload, payload); e != nil || payload.Header == nil {
		return nil, nil, fail("DEFINITION", "missing header")
	}
	if e := proto.Unmarshal(payload.Header.ChannelHeader, ch); e != nil {
		return nil, nil, e
	}
	if ch.Type != int32(common.HeaderType_ENDORSER_TRANSACTION) || ch.ChannelId != channelName || ch.Timestamp == nil {
		return nil, nil, nil
	}
	if e := proto.Unmarshal(payload.Header.SignatureHeader, sh); e != nil {
		return nil, nil, e
	}
	if e := proto.Unmarshal(payload.Data, tx); e != nil || len(tx.Actions) != 1 {
		return nil, nil, nil
	}
	cap, cpp, invocation := &peer.ChaincodeActionPayload{}, &peer.ChaincodeProposalPayload{}, &peer.ChaincodeInvocationSpec{}
	if e := proto.Unmarshal(tx.Actions[0].Payload, cap); e != nil || cap.Action == nil {
		return nil, nil, nil
	}
	if e := proto.Unmarshal(cap.ChaincodeProposalPayload, cpp); e != nil {
		return nil, nil, e
	}
	if e := proto.Unmarshal(cpp.Input, invocation); e != nil {
		return nil, nil, e
	}
	input := invocation.GetChaincodeSpec().GetInput().GetArgs()
	if invocation.GetChaincodeSpec().GetChaincodeId().GetName() != "_lifecycle" || len(input) != 2 || string(input[0]) != "CommitChaincodeDefinition" {
		return nil, nil, nil
	}
	at := ch.Timestamp.AsTime().UTC()
	creator, _, e := c.identity(sh.Creator, at)
	if e != nil {
		return nil, nil, e
	}
	if e := checkSignature(creator, env.Payload, env.Signature); e != nil {
		return nil, nil, e
	}
	response := &peer.ProposalResponsePayload{}
	if e := proto.Unmarshal(cap.Action.ProposalResponsePayload, response); e != nil {
		return nil, nil, e
	}
	h := sha256.New()
	h.Write(payload.Header.ChannelHeader)
	h.Write(payload.Header.SignatureHeader)
	h.Write(cap.ChaincodeProposalPayload)
	if !bytes.Equal(h.Sum(nil), response.ProposalHash) {
		return nil, nil, fail("PROPOSAL_HASH", "definition proposal hash differs")
	}
	ids := []*verifiedIdentity{}
	for _, endorsement := range cap.Action.Endorsements {
		cert, id, e := c.identity(endorsement.Endorser, at)
		if e != nil {
			return nil, nil, e
		}
		if e := checkSignature(cert, append(append([]byte{}, cap.Action.ProposalResponsePayload...), endorsement.Endorser...), endorsement.Signature); e != nil {
			return nil, nil, e
		}
		ids = append(ids, id)
	}
	args, e := decodeCommit(input[1])
	return args, ids, e
}

func loadTrust(in TrustInput) (*Trust, error) {
	if e := anchored(in.ConfigBlock, in.ConfigSHA, "channel configuration block"); e != nil {
		return nil, e
	}
	if e := anchored(in.DefinitionBlock, in.DefinitionSHA, "chaincode definition block"); e != nil {
		return nil, e
	}
	config, block, e := loadConfig(in.ConfigBlock)
	if e != nil {
		return nil, e
	}
	status := "NOT_CHECKED: no genesis block supplied"
	if len(in.GenesisBlock) > 0 || in.GenesisSHA != "" {
		if e := anchored(in.GenesisBlock, in.GenesisSHA, "genesis block"); e != nil {
			return nil, e
		}
		genesis, first, e := loadConfig(in.GenesisBlock)
		if e != nil {
			return nil, e
		}
		if first.Header.Number != 0 {
			return nil, fail("GENESIS_BLOCK", "block 0 required")
		}
		status = "IDENTICAL: configuration block is the genesis block"
		if config.number > 0 {
			at, e := envelopeTime(block.Data.Data[0])
			if e != nil {
				return nil, e
			}
			index, e := genesis.verifyBlockSignature(block, at)
			if e != nil {
				return nil, fail("CONFIG_NOT_SIGNED_UNDER_GENESIS", "%v", e)
			}
			if index != config.number {
				return nil, fail("CONFIG_EPOCH", "configuration block does not name itself as last configuration")
			}
			status = "PASS: orderer signature satisfies the genesis BlockValidation policy"
		}
	}
	definition, e := config.loadDefinition(in.DefinitionBlock)
	if e != nil {
		return nil, e
	}
	return &Trust{config, definition, &TrustSummary{ConfigBlockNumber: config.number, ConfigBlockSHA256: in.ConfigSHA, ConfigSignedUnderGenesis: status,
		DefinitionBlockNumber: definition.number, DefinitionBlockSHA256: in.DefinitionSHA, DefinitionSequence: definition.sequence, EndorsementPolicy: definition.ref,
		EndorserOrganizations:      map[string]int{},
		IndependenceOfAnchorDigest: "Supplied by the caller; this program cannot establish that they were obtained independently of the capture operator"}}, nil
}

func (t *Trust) checkBlock(block *common.Block, first bool) error {
	if len(block.Data.Data) == 0 {
		return fail("EMPTY_BLOCK", "block %d", block.Header.Number)
	}
	for _, envelope := range block.Data.Data {
		if e := wellFormed(envelope); e != nil {
			return e
		}
		t.summary.WellFormedEnvelopes++
	}
	at, e := envelopeTime(block.Data.Data[0])
	if e != nil {
		return e
	}
	index, e := t.config.verifyBlockSignature(block, at)
	if e != nil {
		return e
	}
	if index != t.config.number {
		return fail("CONFIG_EPOCH", "block %d names configuration %d, supplied %d", block.Header.Number, index, t.config.number)
	}
	if first {
		hash, e := headerHash(t.definition.header)
		if e != nil {
			return e
		}
		if block.Header.Number != t.definition.number+1 || !bytes.Equal(hash, block.Header.PreviousHash) {
			return fail("DEFINITION_LINK", "capture does not start immediately after the definition block")
		}
		t.summary.FirstBlockCovered = block.Header.Number
	}
	t.summary.OrdererSignedBlocks++
	t.summary.LastBlockCovered = block.Header.Number
	return nil
}

func (t *Trust) checkTransaction(ev *txEvidence) error {
	creator, _, e := t.config.identity(ev.creator, ev.at)
	if e != nil {
		return e
	}
	if e := checkSignature(creator, ev.payload, ev.signature); e != nil {
		return e
	}
	ids := []*verifiedIdentity{}
	for _, item := range ev.endorsements {
		cert, id, e := t.config.identity(item.Endorser, ev.at)
		if e != nil {
			return e
		}
		if e := checkSignature(cert, append(append([]byte{}, ev.response...), item.Endorser...), item.Signature); e != nil {
			return e
		}
		ids = append(ids, id)
	}
	if !t.definition.policy(ids) {
		return fail("ENDORSEMENT_POLICY", "committed endorsement policy not satisfied")
	}
	if len(ev.lifecycle) != 1 || ev.lifecycle[0].Key != sequenceKey || ev.lifecycle[0].Version == nil ||
		ev.lifecycle[0].Version.BlockNum != t.definition.number || ev.lifecycle[0].Version.TxNum != t.definition.index {
		return fail("DEFINITION_READ", "transaction was not endorsed under the supplied definition")
	}
	t.summary.PolicySatisfyingTx++
	seen := map[string]bool{}
	for _, id := range ids {
		if !seen[id.mspID] {
			seen[id.mspID] = true
			t.summary.EndorserOrganizations[id.mspID]++
		}
	}
	return nil
}

func (t *Trust) finish() {
	t.summary.CoverageStatement = fmt.Sprintf("Decisions are verified as of block %d. Later transactions, including revocations, are not covered.", t.summary.LastBlockCovered)
}

// Genesis-only diagnostics cannot authenticate the active configuration.
func diagnose(capture []*common.Block, genesisRaw []byte) (map[string]any, error) {
	genesis, _, e := loadConfig(genesisRaw)
	if e != nil {
		return nil, e
	}
	ok, malformed, empty := 0, 0, 0
	failures, epochs := map[string]int{}, map[uint64]int{}
	firstFailure := uint64(0)
	for _, block := range capture {
		if len(block.Data.Data) == 0 {
			empty++
			continue
		}
		for _, env := range block.Data.Data {
			if wellFormed(env) != nil {
				malformed++
			}
		}
		at, e := envelopeTime(block.Data.Data[0])
		if e != nil {
			return nil, e
		}
		index, e := genesis.verifyBlockSignature(block, at)
		if e != nil {
			if a, is := e.(*auditError); is {
				failures[a.Code]++
			} else {
				failures["OTHER"]++
			}
			if firstFailure == 0 {
				firstFailure = block.Header.Number
			}
			continue
		}
		ok++
		epochs[index]++
	}
	names := []string{}
	for id := range genesis.orgs {
		names = append(names, id)
	}
	sort.Strings(names)
	return map[string]any{"result": "DIAGNOSTIC_ONLY_NOT_A_PASS", "genesisSHA256": genesis.digest, "genesisMSPs": names, "blocks": len(capture), "ordererSignaturesChainedToGenesis": ok,
		"signatureFailures": failures, "firstFailureBlock": firstFailure, "lastConfigIndexes": epochs, "nonCanonicalEnvelopes": malformed, "emptyBlocks": empty,
		"notEstablished": []string{"configuration epoch at the captured blocks", "membership added after genesis", "endorsement policy", "that the genesis file was obtained independently"}}, nil
}
