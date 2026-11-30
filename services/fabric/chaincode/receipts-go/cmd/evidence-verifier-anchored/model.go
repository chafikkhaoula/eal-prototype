package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hyperledger/fabric-protos-go-apiv2/ledger/rwset/kvrwset"
)

const gatewayPin = "040b44d2d66a16e7f5eecaeed7086ccb0435dd0b42b6cbd65e8afd291adde24b"
const snapshotDomain = "EAL_CONSENT_POLICY_V1\n"
const upsert = "UpsertConsentAndCreateReceipt"
const revoke = "RevokeConsentAndCreateReceipt"
const evaluate = "EvaluateAccessAndCreateReceipt"

var peers = []string{"peer0.org1.example.com", "peer0.org2.example.com", "peer0.org3.example.com", "peer0.org4.example.com", "peer1.org1.example.com", "peer1.org2.example.com", "peer1.org3.example.com"}

type auditError struct{ Code, Message string }

func (e *auditError) Error() string { return e.Code + ": " + e.Message }
func fail(code, format string, args ...any) error {
	return &auditError{code, fmt.Sprintf(format, args...)}
}
func require(ok bool, code, text string) error {
	if !ok {
		return fail(code, "%s", text)
	}
	return nil
}
func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

// Reject duplicate JSON object keys at every depth, rather than silently using
// the last value. UseNumber preserves integer values in untrusted exports.
func strictJSON(data []byte, target any) error {
	if !utf8.Valid(data) {
		return fail("JSON_UTF8", "invalid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 80 {
			return fail("JSON_DEPTH", "JSON nesting limit exceeded")
		}
		token, e := decoder.Token()
		if e != nil {
			return e
		}
		delimiter, isDelimiter := token.(json.Delim)
		if !isDelimiter {
			return nil
		}
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				key, e := decoder.Token()
				if e != nil {
					return e
				}
				name, ok := key.(string)
				if !ok {
					return fail("JSON_KEY", "non-string object key")
				}
				if seen[name] {
					return fail("DUPLICATE_JSON_KEY", "duplicate object key %q", name)
				}
				seen[name] = true
				if e = walk(depth + 1); e != nil {
					return e
				}
			}
			ending, e := decoder.Token()
			if e != nil {
				return e
			}
			if ending != json.Delim('}') {
				return fail("JSON_OBJECT", "unterminated object")
			}
		case '[':
			for decoder.More() {
				if e := walk(depth + 1); e != nil {
					return e
				}
			}
			ending, e := decoder.Token()
			if e != nil {
				return e
			}
			if ending != json.Delim(']') {
				return fail("JSON_ARRAY", "unterminated array")
			}
		default:
			return fail("JSON_DELIMITER", "unexpected JSON delimiter")
		}
		return nil
	}
	if e := walk(0); e != nil {
		return e
	}
	if _, e := decoder.Token(); e != io.EOF {
		return fail("JSON_TRAILING_DATA", "one JSON value required")
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}
func jsonValue(data []byte) (any, error) {
	var value any
	e := strictJSON(data, &value)
	return value, e
}
func canonicalVersion(text string) (int, error) {
	n, e := strconv.ParseInt(text, 10, 32)
	if e != nil || n < 0 || n >= 2147483647 || strconv.FormatInt(n, 10) != text {
		return 0, fail("EXPECTED_VERSION", "noncanonical expectedVersion")
	}
	return int(n), nil
}

type Position struct {
	Block uint64 `json:"blockNumber"`
	Index uint64 `json:"transactionIndex"`
}

func (p Position) key() string { return fmt.Sprintf("%d:%d", p.Block, p.Index) }

type Policy struct {
	DocType   string   `json:"docType"`
	Patient   string   `json:"patientPseudoId"`
	Orgs      []string `json:"allowedOrgs"`
	Resources []string `json:"resourceTypes"`
	Purpose   string   `json:"purpose"`
	Enabled   bool     `json:"enabled"`
	From      string   `json:"validFrom"`
	Until     string   `json:"validUntil"`
	Version   int      `json:"version"`
	Updated   string   `json:"updatedAt"`
}
type Receipt struct {
	EvidenceVersion   string `json:"evidenceVersion,omitempty"`
	ActorID           string `json:"actorId,omitempty"`
	ActorOrg          string `json:"actorOrg,omitempty"`
	ActorRole         string `json:"actorRole,omitempty"`
	ActorKeySHA256    string `json:"actorKeySHA256,omitempty"`
	RegistrySHA256    string `json:"registrySHA256,omitempty"`
	SignedRequestJSON string `json:"signedRequestJSON,omitempty"`
	ActorSignature    string `json:"actorSignature,omitempty"`
	RequestID         string `json:"requestId,omitempty"`
	PublishReceiptID  string `json:"publishReceiptId,omitempty"`
	TargetCID         string `json:"targetCID,omitempty"`

	DocType       string `json:"docType"`
	ID            string `json:"id"`
	Patient       string `json:"patientPseudoId"`
	Event         string `json:"eventType"`
	BundleCID     string `json:"bundleCID"`
	FileCID       string `json:"fileCID"`
	Decision      string `json:"decision"`
	Reason        string `json:"reason"`
	Org           string `json:"requestOrg"`
	Resource      string `json:"resourceType"`
	Purpose       string `json:"purpose"`
	PolicyVersion string `json:"policyVersion"`
	From          string `json:"validFrom"`
	Until         string `json:"validUntil"`
	Profile       string `json:"profileVersion"`
	Validation    bool   `json:"validationPassed"`
	Timestamp     string `json:"txTimestamp"`
	TxID          string `json:"txId"`
	IssuerMSP     string `json:"issuerMSPID"`
	IssuerID      string `json:"issuerId"`
	IssuerSHA     string `json:"issuerCertificateSHA256"`
	Mutation      string `json:"mutationMethod"`
	Evaluation    string `json:"evaluationMethod"`
	Snapshot      string `json:"policySnapshotJSON"`
	Hash          string `json:"policyHash"`
	Previous      string `json:"previousPolicySnapshotJSON"`
	PreviousHash  string `json:"previousPolicyHash"`
}
type Record struct {
	Position   Position         `json:"position"`
	TxID       string           `json:"txId"`
	Status     string           `json:"validationStatus"`
	Code       int32            `json:"validationCode"`
	Function   string           `json:"function"`
	Args       []string         `json:"args"`
	Timestamp  time.Time        `json:"proposalTimestamp"`
	Receipt    Receipt          `json:"receipt"`
	RawReceipt json.RawMessage  `json:"rawReceipt"`
	KV         *kvrwset.KVRWSet `json:"-"`
}
type HistoryEvent struct {
	Position      Position  `json:"position"`
	TxID          string    `json:"txId"`
	Patient       string    `json:"patientPseudoId"`
	ReceiptID     string    `json:"receiptId"`
	Event         string    `json:"eventType"`
	Status        string    `json:"validationStatus"`
	Decision      string    `json:"decision"`
	PolicyVersion int       `json:"policyVersion"`
	PolicyHash    string    `json:"policyHash"`
	PolicyRead    *Position `json:"policyReadVersion,omitempty"`
	Applied       bool      `json:"appliedToWorldState"`
	Snapshot      string    `json:"policySnapshotJSON"`
}
type Reference struct {
	SHA                string                     `json:"archiveSHA256"`
	First              uint64                     `json:"firstBlock"`
	Last               uint64                     `json:"lastBlock"`
	BlockCount         int                        `json:"blockCount"`
	Captures           int                        `json:"rawBlockCaptures"`
	HeaderLinks        int                        `json:"adjacentHeaderLinks"`
	Signatures         int                        `json:"endorsementSignatures"`
	EnvelopeSignatures int                        `json:"envelopeSignatures"`
	Records            []*Record                  `json:"-"`
	Expected           map[string]json.RawMessage `json:"-"`
	Invalid            map[string]*Record         `json:"-"`
	History            []HistoryEvent             `json:"history"`
	Valid              int                        `json:"validTransactions"`
	InvalidCount       int                        `json:"invalidTransactions"`
	Patients           int                        `json:"patientsWithHistory"`
	SnapshotHashes     int                        `json:"currentSnapshotHashes"`
	PreviousHashes     int                        `json:"previousSnapshotHashes"`
	OracleChecks       int                        `json:"independentAccessDecisionChecks"`
}

// Independent policy predicate and ordered denial reasons for EAL's published
// exact-string rules. Evaluation uses the signed proposal time, not wall time.
func oracle(p Policy, org, resource, purpose string, at time.Time) (string, string, error) {
	if !p.Enabled {
		return "DENIED", "Policy disabled", nil
	}
	parse := func(value string) (*time.Time, error) {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, nil
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02"} {
			if t, e := time.Parse(layout, value); e == nil {
				t = t.UTC()
				return &t, nil
			}
		}
		return nil, fail("ORACLE_INVALID_TIME", "invalid consent validity time")
	}
	start, e := parse(p.From)
	if e != nil {
		return "", "", e
	}
	end, e := parse(p.Until)
	if e != nil {
		return "", "", e
	}
	member := func(set []string, value string) bool {
		if len(set) == 0 {
			return true
		}
		for _, v := range set {
			if v == value {
				return true
			}
		}
		return false
	}
	checks := []struct {
		ok     bool
		reason string
	}{
		{start == nil || !at.Before(*start), "Policy not yet active"},
		{end == nil || !at.After(*end), "Policy expired"},
		{member(p.Orgs, org), "Requesting organization not allowed"},
		{member(p.Resources, resource), "Resource type not allowed"},
		{p.Purpose == "" || p.Purpose == purpose, "Purpose not allowed"},
	}
	for _, c := range checks {
		if !c.ok {
			return "DENIED", c.reason, nil
		}
	}
	return "GRANTED", "Allowed by policy", nil
}
