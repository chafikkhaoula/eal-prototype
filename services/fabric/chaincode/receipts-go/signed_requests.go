package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const requestDomain = "EAL_SIGNED_REQUEST_V1\n"

var signedIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)

type ActorRecord struct {
	ActorID       string   `json:"actorId"`
	Organization  string   `json:"organization"`
	Role          string   `json:"role"`
	PublicKeySPKI string   `json:"publicKeySPKI"`
	Patients      []string `json:"patients"`
	Enabled       bool     `json:"enabled"`
}
type actorRegistry struct {
	Schema string        `json:"schema"`
	Actors []ActorRecord `json:"actors"`
}
type SignedRequest struct {
	Schema          string          `json:"schema"`
	ActorID         string          `json:"actorId"`
	Operation       string          `json:"operation"`
	RequestID       string          `json:"requestId"`
	IssuedAt        string          `json:"issuedAt"`
	ExpiresAt       string          `json:"expiresAt"`
	PatientPseudoID string          `json:"patientPseudoId"`
	ProfileVersion  string          `json:"profileVersion"`
	Parameters      json.RawMessage `json:"parameters"`
}
type consentParameters struct {
	AllowedOrgs     []string `json:"allowedOrgs"`
	ResourceTypes   []string `json:"resourceTypes"`
	Purpose         string   `json:"purpose"`
	Enabled         bool     `json:"enabled"`
	ValidFrom       string   `json:"validFrom"`
	ValidUntil      string   `json:"validUntil"`
	ExpectedVersion int      `json:"expectedVersion"`
}
type revokeParameters struct {
	ExpectedVersion int `json:"expectedVersion"`
}
type accessParameters struct {
	PublishReceiptID string `json:"publishReceiptId"`
	TargetPart       string `json:"targetPart"`
	Purpose          string `json:"purpose"`
}

// JSON is signed verbatim. Reject duplicate members recursively so another
// implementation cannot interpret the same signed bytes using a different key.
func strictJSON(data []byte, target interface{}) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("JSON must be UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var visit func(int) error
	visit = func(depth int) error {
		if depth > 80 {
			return fmt.Errorf("JSON nesting limit exceeded")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return fmt.Errorf("duplicate or invalid JSON member")
				}
				seen[name] = true
				if err := visit(depth + 1); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err := visit(depth + 1); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unexpected JSON delimiter")
		}
		_, err = decoder.Token()
		return err
	}
	if err := visit(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}
func closedJSON(data []byte, target interface{}, fields ...string) error {
	var members map[string]json.RawMessage
	if err := strictJSON(data, &members); err != nil {
		return err
	}
	if len(members) != len(fields) {
		return fmt.Errorf("missing or unknown fields")
	}
	for _, field := range fields {
		value, ok := members[field]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("missing or null field %s", field)
		}
	}
	return strictJSON(data, target)
}
func canonicalBase64(value string) ([]byte, error) {
	result, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(result) != value {
		return nil, fmt.Errorf("invalid unpadded base64url")
	}
	return result, nil
}
func signedReceiptID(actor, request string) string {
	return fmt.Sprintf("signed-%x", sha256.Sum256([]byte(actor+"\x00"+request)))
}

func (s *SmartContract) verifyActorRequest(ctx contractapi.TransactionContextInterface, body, signature string) (*SignedRequest, *ActorRecord, string, error) {
	if _, err := requireGatewayWriter(ctx); err != nil {
		return nil, nil, "", err
	}
	if len(body) == 0 || len(body) > 16384 {
		return nil, nil, "", fmt.Errorf("invalid signed request size")
	}
	var request SignedRequest
	if err := closedJSON([]byte(body), &request, "schema", "actorId", "operation", "requestId", "issuedAt", "expiresAt", "patientPseudoId", "profileVersion", "parameters"); err != nil {
		return nil, nil, "", err
	}
	if request.Schema != "EAL_SIGNED_REQUEST_V1" || !signedIdentifier.MatchString(request.ActorID) || !signedIdentifier.MatchString(request.RequestID) || request.PatientPseudoID == "" || request.ProfileVersion == "" {
		return nil, nil, "", fmt.Errorf("invalid signed request identity/schema")
	}
	raw := trustedActorsJSON
	if s.registryJSON != "" {
		raw = s.registryJSON
	}
	var registry actorRegistry
	if err := strictJSON([]byte(raw), &registry); err != nil {
		return nil, nil, "", err
	}
	if registry.Schema != "EAL_ACTOR_REGISTRY_V1" {
		return nil, nil, "", fmt.Errorf("invalid actor registry schema")
	}
	var actor *ActorRecord
	seen := map[string]bool{}
	for i := range registry.Actors {
		row := &registry.Actors[i]
		if seen[row.ActorID] {
			return nil, nil, "", fmt.Errorf("duplicate actor")
		}
		seen[row.ActorID] = true
		if row.ActorID == request.ActorID {
			actor = row
		}
	}
	if actor == nil || !actor.Enabled || actor.Organization == "" || !containsString(actor.Patients, request.PatientPseudoID) {
		return nil, nil, "", fmt.Errorf("actor enrollment or patient scope mismatch")
	}
	allowed := request.Operation == "ACCESS_EVALUATE" && (actor.Role == "Requester" || actor.Role == "Admin") ||
		(request.Operation == "CONSENT_UPSERT" || request.Operation == "CONSENT_REVOKE") && (actor.Role == "ConsentManager" || actor.Role == "Admin")
	if !allowed {
		return nil, nil, "", fmt.Errorf("actor role cannot authorize this operation")
	}
	der, err := canonicalBase64(actor.PublicKeySPKI)
	if err != nil {
		return nil, nil, "", err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, nil, "", err
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, nil, "", fmt.Errorf("P-256 actor key required")
	}
	proof, err := canonicalBase64(signature)
	if err != nil || len(proof) != 64 {
		return nil, nil, "", fmt.Errorf("64-byte P1363 signature required")
	}
	digest := sha256.Sum256([]byte(requestDomain + body))
	if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(proof[:32]), new(big.Int).SetBytes(proof[32:])) {
		return nil, nil, "", fmt.Errorf("invalid actor signature")
	}
	issued, err := time.Parse(time.RFC3339Nano, request.IssuedAt)
	if err != nil {
		return nil, nil, "", err
	}
	expires, err := time.Parse(time.RFC3339Nano, request.ExpiresAt)
	if err != nil {
		return nil, nil, "", err
	}
	stamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return nil, nil, "", err
	}
	if stamp == nil {
		return nil, nil, "", fmt.Errorf("proposal time required")
	}
	if err := stamp.CheckValid(); err != nil {
		return nil, nil, "", err
	}
	now := stamp.AsTime()
	if !expires.After(issued) || expires.Sub(issued) > 5*time.Minute || now.Before(issued) || now.After(expires) {
		return nil, nil, "", fmt.Errorf("request is outside its signed lifetime")
	}
	return &request, actor, fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), nil
}

func (s *SmartContract) SubmitSignedRequest(ctx contractapi.TransactionContextInterface, body, signature string) (*Receipt, error) {
	request, actor, registryHash, err := s.verifyActorRequest(ctx, body, signature)
	if err != nil {
		return nil, err
	}
	id := signedReceiptID(actor.ActorID, request.RequestID)
	nonce := "actor-request:" + id
	previous, err := ctx.GetStub().GetState(nonce)
	if err != nil {
		return nil, err
	}
	if previous != nil {
		return nil, fmt.Errorf("signed request nonce already consumed")
	}
	var receipt *Receipt
	switch request.Operation {
	case "CONSENT_UPSERT":
		var p consentParameters
		if err := closedJSON(request.Parameters, &p, "allowedOrgs", "resourceTypes", "purpose", "enabled", "validFrom", "validUntil", "expectedVersion"); err != nil {
			return nil, err
		}
		var from, until time.Time
		if p.ValidFrom != "" {
			from, err = time.Parse(time.RFC3339Nano, p.ValidFrom)
			if err != nil {
				return nil, err
			}
		}
		if p.ValidUntil != "" {
			until, err = time.Parse(time.RFC3339Nano, p.ValidUntil)
			if err != nil {
				return nil, err
			}
		}
		if !from.IsZero() && !until.IsZero() && until.Before(from) {
			return nil, fmt.Errorf("reversed policy validity bounds")
		}
		orgs, _ := json.Marshal(p.AllowedOrgs)
		resources, _ := json.Marshal(p.ResourceTypes)
		receipt, err = s.upsertConsentAndCreateReceipt(ctx, id, request.PatientPseudoID, string(orgs), string(resources), p.Purpose, strconv.FormatBool(p.Enabled), p.ValidFrom, p.ValidUntil, strconv.Itoa(p.ExpectedVersion), request.ProfileVersion)
		if receipt != nil {
			receipt.MutationMethod = "SignedConsentUpsertV2"
		}
	case "CONSENT_REVOKE":
		var p revokeParameters
		if err := closedJSON(request.Parameters, &p, "expectedVersion"); err != nil {
			return nil, err
		}
		receipt, err = s.revokeConsentAndCreateReceipt(ctx, id, request.PatientPseudoID, strconv.Itoa(p.ExpectedVersion), request.ProfileVersion)
		if receipt != nil {
			receipt.MutationMethod = "SignedConsentRevokeV2"
		}
	case "ACCESS_EVALUATE":
		var p accessParameters
		if err := closedJSON(request.Parameters, &p, "publishReceiptId", "targetPart", "purpose"); err != nil {
			return nil, err
		}
		if p.PublishReceiptID == "" || strings.TrimSpace(p.Purpose) == "" {
			return nil, fmt.Errorf("publication and purpose required")
		}
		published, readErr := s.ReadReceipt(ctx, p.PublishReceiptID)
		if readErr != nil {
			return nil, readErr
		}
		if published.DocType != "PublishReceipt" || published.EventType != "PUBLISH" || !published.ValidationPassed || published.PatientPseudoID != request.PatientPseudoID || published.ResourceType == "" {
			return nil, fmt.Errorf("publication does not match signed patient/resource")
		}
		var cid string
		switch p.TargetPart {
		case "file":
			cid = published.FileCID
		case "bundle":
			cid = published.BundleCID
		default:
			return nil, fmt.Errorf("select file or bundle")
		}
		if cid == "" {
			return nil, fmt.Errorf("publication has no selected content part")
		}
		receipt, err = s.evaluateAccessAndCreateReceipt(ctx, id, request.PatientPseudoID, actor.Organization, published.ResourceType, p.Purpose, request.ProfileVersion)
		if receipt != nil {
			receipt.PublishReceiptID = published.ID
			receipt.TargetCID = cid
			receipt.EvaluationMethod = "EvaluatePublishedAccessV2"
		}
	default:
		return nil, fmt.Errorf("unsupported signed operation")
	}
	if err != nil {
		return nil, err
	}
	der, _ := canonicalBase64(actor.PublicKeySPKI)
	receipt.EvidenceVersion = "EAL_EVIDENCE_V2"
	receipt.ActorID = actor.ActorID
	receipt.ActorOrg = actor.Organization
	receipt.ActorRole = actor.Role
	receipt.ActorKeySHA256 = fmt.Sprintf("%x", sha256.Sum256(der))
	receipt.RegistrySHA256 = registryHash
	receipt.SignedRequestJSON = body
	receipt.ActorSignature = signature
	receipt.RequestID = request.RequestID
	data, err := json.Marshal(receipt)
	if err != nil {
		return nil, err
	}
	if err := ctx.GetStub().PutState(receiptKey(id), data); err != nil {
		return nil, err
	}
	if err := ctx.GetStub().PutState(nonce, []byte(fmt.Sprintf("%x", sha256.Sum256([]byte(body))))); err != nil {
		return nil, err
	}
	return receipt, nil
}

// The historical entry points stay discoverable for migration diagnostics, but
// cannot authorize unsigned mutations even for the pinned gateway identity.
func (s *SmartContract) EvaluateAccessAndCreateReceipt(ctx contractapi.TransactionContextInterface, id, patient, org, resource, purpose, profile string) (*Receipt, error) {
	if _, err := requireGatewayWriter(ctx); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("actor signature required: use SubmitSignedRequest")
}
func (s *SmartContract) UpsertConsentAndCreateReceipt(ctx contractapi.TransactionContextInterface, id, patient, orgs, resources, purpose, enabled, from, until, version, profile string) (*Receipt, error) {
	if _, err := requireGatewayWriter(ctx); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("actor signature required: use SubmitSignedRequest")
}
func (s *SmartContract) RevokeConsentAndCreateReceipt(ctx contractapi.TransactionContextInterface, id, patient, version, profile string) (*Receipt, error) {
	if _, err := requireGatewayWriter(ctx); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("actor signature required: use SubmitSignedRequest")
}
