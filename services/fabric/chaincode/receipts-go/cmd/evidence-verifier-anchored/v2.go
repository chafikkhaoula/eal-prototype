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
	"github.com/hyperledger/fabric-protos-go-apiv2/ledger/rwset/kvrwset"
	"math/big"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Separate types and predicate/replay implementation: no chaincode evaluator is imported.
type Actor struct {
	ID       string   `json:"actorId"`
	Org      string   `json:"organization"`
	Role     string   `json:"role"`
	Public   string   `json:"publicKeySPKI"`
	Patients []string `json:"patients"`
	Enabled  bool     `json:"enabled"`
}
type Registry struct {
	Schema string  `json:"schema"`
	Actors []Actor `json:"actors"`
}
type Intent struct {
	Schema     string          `json:"schema"`
	Actor      string          `json:"actorId"`
	Operation  string          `json:"operation"`
	RequestID  string          `json:"requestId"`
	Issued     string          `json:"issuedAt"`
	Expires    string          `json:"expiresAt"`
	Patient    string          `json:"patientPseudoId"`
	Profile    string          `json:"profileVersion"`
	Parameters json.RawMessage `json:"parameters"`
}
type ConsentParameters struct {
	Orgs      []string `json:"allowedOrgs"`
	Resources []string `json:"resourceTypes"`
	Purpose   string   `json:"purpose"`
	Enabled   bool     `json:"enabled"`
	From      string   `json:"validFrom"`
	Until     string   `json:"validUntil"`
	Version   int      `json:"expectedVersion"`
}
type AccessParameters struct {
	Publication string `json:"publishReceiptId"`
	Part        string `json:"targetPart"`
	Purpose     string `json:"purpose"`
}
type RevokeParameters struct {
	Version int `json:"expectedVersion"`
}
type stateEntry struct {
	Data     []byte
	Position Position
}

func closedJSON(raw []byte, target any, fields ...string) error {
	var object map[string]json.RawMessage
	if e := strictJSON(raw, &object); e != nil {
		return e
	}
	if len(object) != len(fields) {
		return fail("SCHEMA", "missing or unknown fields")
	}
	for _, field := range fields {
		value, ok := object[field]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fail("SCHEMA", "missing/null %s", field)
		}
	}
	return strictJSON(raw, target)
}
func unpadded(value string) ([]byte, error) {
	raw, e := base64.RawURLEncoding.DecodeString(value)
	if e != nil || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil, fail("BASE64", "noncanonical base64url")
	}
	return raw, nil
}
func verifyIntent(record *Record, registry Registry, registryHash string) (*Intent, *Actor, error) {
	r := record.Receipt
	if len(record.Args) != 2 || record.Args[0] != r.SignedRequestJSON || record.Args[1] != r.ActorSignature || len(record.Args[0]) > 16384 {
		return nil, nil, fail("SIGNED_INVOCATION", "receipt differs from invocation")
	}
	var intent Intent
	if e := closedJSON([]byte(record.Args[0]), &intent, "schema", "actorId", "operation", "requestId", "issuedAt", "expiresAt", "patientPseudoId", "profileVersion", "parameters"); e != nil {
		return nil, nil, e
	}
	validID := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
	if intent.Schema != "EAL_SIGNED_REQUEST_V1" || !validID.MatchString(intent.Actor) || !validID.MatchString(intent.RequestID) || intent.Patient == "" || intent.Profile == "" {
		return nil, nil, fail("INTENT_SCHEMA", "invalid identity/schema")
	}
	var actor *Actor
	seen := map[string]bool{}
	for i := range registry.Actors {
		row := &registry.Actors[i]
		if seen[row.ID] {
			return nil, nil, fail("REGISTRY", "duplicate actor")
		}
		seen[row.ID] = true
		if row.ID == intent.Actor {
			actor = row
		}
	}
	if actor == nil || !actor.Enabled || actor.Org == "" {
		return nil, nil, fail("ACTOR", "actor not enabled")
	}
	scoped := false
	for _, patient := range actor.Patients {
		scoped = scoped || patient == intent.Patient
	}
	allowed := intent.Operation == "ACCESS_EVALUATE" && (actor.Role == "Requester" || actor.Role == "Admin") || (intent.Operation == "CONSENT_UPSERT" || intent.Operation == "CONSENT_REVOKE") && (actor.Role == "ConsentManager" || actor.Role == "Admin")
	if !scoped || !allowed {
		return nil, nil, fail("AUTHORITY_SCOPE", "role/patient scope differs")
	}
	der, e := unpadded(actor.Public)
	if e != nil {
		return nil, nil, e
	}
	parsed, e := x509.ParsePKIXPublicKey(der)
	if e != nil {
		return nil, nil, e
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, nil, fail("ACTOR_KEY", "P-256 required")
	}
	signature, e := unpadded(r.ActorSignature)
	if e != nil || len(signature) != 64 {
		return nil, nil, fail("ACTOR_SIGNATURE", "P1363 signature required")
	}
	sum := sha256.Sum256([]byte("EAL_SIGNED_REQUEST_V1\n" + record.Args[0]))
	if !ecdsa.Verify(key, sum[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return nil, nil, fail("ACTOR_SIGNATURE", "signature mismatch")
	}
	issued, e := time.Parse(time.RFC3339Nano, intent.Issued)
	if e != nil {
		return nil, nil, e
	}
	expires, e := time.Parse(time.RFC3339Nano, intent.Expires)
	if e != nil {
		return nil, nil, e
	}
	if !expires.After(issued) || expires.Sub(issued) > 5*time.Minute || record.Timestamp.Before(issued) || record.Timestamp.After(expires) {
		return nil, nil, fail("INTENT_TIME", "proposal outside signed lifetime")
	}
	id := "signed-" + digest([]byte(intent.Actor+"\x00"+intent.RequestID))
	if r.ID != id || r.EvidenceVersion != "EAL_EVIDENCE_V2" || r.ActorID != actor.ID || r.ActorOrg != actor.Org || r.ActorRole != actor.Role || r.ActorKeySHA256 != digest(der) || r.RegistrySHA256 != registryHash || r.RequestID != intent.RequestID || r.Patient != intent.Patient || r.Profile != intent.Profile {
		return nil, nil, fail("ACTOR_BINDING", "identity/registry/request binding differs")
	}
	return &intent, actor, nil
}

func replayV2(ref *Reference, registry Registry, registryHash string) error {
	state := map[string]stateEntry{}
	history := map[string]map[string]stateEntry{}
	ref.Expected = map[string]json.RawMessage{}
	ref.Invalid = map[string]*Record{}
	patients := map[string]bool{}
	for _, record := range ref.Records {
		if e := applyV2(ref, record, state, history, registry, registryHash); e != nil {
			return fmt.Errorf("tx %s at %s: %w", record.TxID, record.Position.key(), e)
		}
		if record.Function == "SubmitSignedRequest" {
			r := record.Receipt
			version, _ := strconv.Atoi(r.PolicyVersion)
			var policyRead *Position
			for _, read := range record.KV.Reads {
				if read.Key == "consent:"+r.Patient && read.Version != nil {
					policyRead = &Position{read.Version.BlockNum, read.Version.TxNum}
				}
			}
			ref.History = append(ref.History, HistoryEvent{record.Position, record.TxID, r.Patient, r.ID, r.Event, record.Status, r.Decision, version, r.Hash, policyRead, record.Code == 0, r.Snapshot})
			if record.Code == 0 {
				patients[r.Patient] = true
			}
		}
	}
	ref.Patients = len(patients)
	return nil
}

func applyV2(ref *Reference, record *Record, state map[string]stateEntry, history map[string]map[string]stateEntry, registry Registry, registryHash string) error {
	r := record.Receipt
	if r.ID == "" || r.Patient == "" || record.KV == nil || len(record.KV.RangeQueriesInfo) > 0 || len(record.KV.MetadataWrites) > 0 {
		return fail("RWSET", "unsupported receipt/read-write set")
	}
	reads := map[string]*kvrwset.KVRead{}
	conflict := false
	for _, read := range record.KV.Reads {
		if read == nil || reads[read.Key] != nil {
			return fail("READS", "duplicate read")
		}
		reads[read.Key] = read
		current, present := state[read.Key]
		if read.Version == nil {
			conflict = conflict || present
			continue
		}
		pos := Position{read.Version.BlockNum, read.Version.TxNum}
		if _, known := history[read.Key][pos.key()]; !known {
			return fail("INCOMPLETE_WINDOW", "read predecessor for %s is outside capture", read.Key)
		}
		conflict = conflict || !present || current.Position != pos
	}
	readAt := func(key string) ([]byte, error) {
		read, ok := reads[key]
		if !ok {
			return nil, fail("REQUIRED_READ", "missing %s", key)
		}
		if read.Version == nil {
			return nil, nil
		}
		pos := Position{read.Version.BlockNum, read.Version.TxNum}
		old, known := history[key][pos.key()]
		if !known {
			return nil, fail("INCOMPLETE_WINDOW", "missing predecessor")
		}
		return old.Data, nil
	}
	newReceipt, ok := reads["receipt:"+r.ID]
	if !ok || newReceipt.Version != nil {
		return fail("RECEIPT_READ", "absent receipt read required")
	}
	expected := map[string][]byte{"receipt:" + r.ID: record.RawReceipt, "\x00patient~ts~id\x00" + r.Patient + "\x00" + r.Timestamp + "\x00" + r.ID + "\x00": {0}}
	if record.Function == "CreateReceipt" {
		want := []string{r.ID, r.Patient, r.Event, r.BundleCID, r.FileCID, r.Decision, r.Org, r.Resource, r.Purpose, r.PolicyVersion, r.Profile, strconv.FormatBool(r.Validation), r.Timestamp}
		if len(reads) != 1 || !reflect.DeepEqual(want, record.Args) || r.DocType != "PublishReceipt" || r.Event != "PUBLISH" || !r.Validation || (strings.TrimSpace(r.BundleCID) == "" && strings.TrimSpace(r.FileCID) == "") || r.EvidenceVersion != "" || r.ActorSignature != "" || r.SignedRequestJSON != "" || r.Snapshot != "" || r.Hash != "" {
			return fail("PUBLICATION", "unbound publication")
		}
	} else if record.Function == "SubmitSignedRequest" {
		intent, actor, e := verifyIntent(record, registry, registryHash)
		if e != nil {
			return e
		}
		nonce := "actor-request:" + r.ID
		read, ok := reads[nonce]
		if !ok || read.Version != nil {
			return fail("NONCE_READ", "absent nonce read required")
		}
		expected[nonce] = []byte(digest([]byte(record.Args[0])))
		if r.BundleCID != "" || r.FileCID != "" || !r.Validation || r.Timestamp != record.Timestamp.UTC().Format(time.RFC3339Nano) {
			return fail("SIGNED_RECEIPT", "unexpected clinical CID/validation/timestamp")
		}
		policyKey := "consent:" + r.Patient
		oldBytes, e := readAt(policyKey)
		if e != nil {
			return e
		}
		var old *Policy
		if oldBytes != nil {
			old = new(Policy)
			if e := strictJSON(oldBytes, old); e != nil {
				return e
			}
			if old.DocType != "consentPolicy" || old.Patient != r.Patient || old.Version < 1 {
				return fail("POLICY", "invalid predecessor")
			}
		}
		var policy Policy
		mutation := false
		switch intent.Operation {
		case "CONSENT_UPSERT":
			var p ConsentParameters
			if e := closedJSON(intent.Parameters, &p, "allowedOrgs", "resourceTypes", "purpose", "enabled", "validFrom", "validUntil", "expectedVersion"); e != nil {
				return e
			}
			previous := 0
			if old != nil {
				previous = old.Version
			}
			if p.Version != previous || p.Version < 0 || p.Version >= 2147483647 || len(p.Orgs) == 0 || len(p.Resources) == 0 || strings.TrimSpace(p.Purpose) == "" {
				return fail("CONSENT_INTENT", "invalid scope/version")
			}
			for _, v := range append(append([]string{}, p.Orgs...), p.Resources...) {
				if strings.TrimSpace(v) == "" {
					return fail("CONSENT_INTENT", "blank scope")
				}
			}
			var from, until time.Time
			if p.From != "" {
				from, e = time.Parse(time.RFC3339Nano, p.From)
				if e != nil {
					return e
				}
			}
			if p.Until != "" {
				until, e = time.Parse(time.RFC3339Nano, p.Until)
				if e != nil {
					return e
				}
			}
			if !from.IsZero() && !until.IsZero() && until.Before(from) {
				return fail("CONSENT_TIME", "reversed bounds")
			}
			policy = Policy{"consentPolicy", r.Patient, p.Orgs, p.Resources, p.Purpose, p.Enabled, p.From, p.Until, p.Version + 1, r.Timestamp}
			event, decision := "CONSENT_UPDATE", "UPDATED"
			if old == nil {
				event, decision = "CONSENT_CREATE", "CREATED"
			}
			if r.Event != event || r.Decision != decision || r.Mutation != "SignedConsentUpsertV2" {
				return fail("CONSENT_RECEIPT", "mutation differs")
			}
			mutation = true
		case "CONSENT_REVOKE":
			var p RevokeParameters
			if e := closedJSON(intent.Parameters, &p, "expectedVersion"); e != nil {
				return e
			}
			if old == nil || !old.Enabled || p.Version != old.Version {
				return fail("REVOKE_INTENT", "invalid predecessor/version")
			}
			policy = *old
			policy.Enabled = false
			policy.Version++
			policy.Updated = r.Timestamp
			if r.Event != "CONSENT_REVOKE" || r.Decision != "REVOKED" || r.Mutation != "SignedConsentRevokeV2" {
				return fail("CONSENT_RECEIPT", "revocation differs")
			}
			mutation = true
		case "ACCESS_EVALUATE":
			var p AccessParameters
			if e := closedJSON(intent.Parameters, &p, "publishReceiptId", "targetPart", "purpose"); e != nil {
				return e
			}
			publication, e := readAt("receipt:" + p.Publication)
			if e != nil {
				return e
			}
			if publication == nil || old == nil {
				return fail("ACCESS_PREDECESSOR", "missing publication/policy")
			}
			var published Receipt
			if e := strictJSON(publication, &published); e != nil {
				return e
			}
			cid := ""
			if p.Part == "file" {
				cid = published.FileCID
			}
			if p.Part == "bundle" {
				cid = published.BundleCID
			}
			if published.DocType != "PublishReceipt" || published.Event != "PUBLISH" || !published.Validation || published.Patient != r.Patient || published.ID != p.Publication || cid == "" || published.Resource == "" || strings.TrimSpace(p.Purpose) == "" || r.PublishReceiptID != published.ID || r.TargetCID != cid || r.Resource != published.Resource || r.Org != actor.Org || r.Purpose != p.Purpose {
				return fail("TARGET_BINDING", "publication/patient/resource/CID/institution differs")
			}
			decision, reason, e := oracle(*old, actor.Org, published.Resource, p.Purpose, record.Timestamp)
			if e != nil {
				return e
			}
			event := "ACCESS_DENIED"
			if decision == "GRANTED" {
				event = "ACCESS_GRANTED"
			}
			if r.DocType != "AccessReceipt" || r.Event != event || r.Decision != decision || r.Reason != reason || r.Evaluation != "EvaluatePublishedAccessV2" || r.Mutation != "" || r.Previous != "" || r.PreviousHash != "" {
				return fail("ACCESS_DECISION", "decision differs")
			}
			if !bytes.Equal(oldBytes, []byte(r.Snapshot)) {
				return fail("ACCESS_SNAPSHOT", "snapshot differs from historical read")
			}
			policy = *old
			ref.OracleChecks++
		default:
			return fail("INTENT_OPERATION", "unsupported operation")
		}
		expectedReads := 3
		if !mutation {
			expectedReads = 4
		}
		if len(reads) != expectedReads {
			return fail("READ_SET", "unexpected reads")
		}
		encoded, e := json.Marshal(policy)
		if e != nil {
			return e
		}
		if !bytes.Equal(encoded, []byte(r.Snapshot)) || digest([]byte(snapshotDomain+r.Snapshot)) != r.Hash || r.PolicyVersion != strconv.Itoa(policy.Version) || r.From != policy.From || r.Until != policy.Until {
			return fail("POLICY_BINDING", "snapshot/version/hash differs")
		}
		if mutation {
			if r.DocType != "ConsentReceipt" || r.Evaluation != "" || r.Org != "" || r.Reason != "" || r.Resource != strings.Join(policy.Resources, ",") || r.Purpose != policy.Purpose || r.TargetCID != "" || r.PublishReceiptID != "" {
				return fail("MUTATION_METADATA", "unexpected mutation metadata")
			}
			expected[policyKey] = encoded
			if old == nil {
				if r.Previous != "" || r.PreviousHash != "" {
					return fail("PREDECESSOR", "creation has predecessor")
				}
			} else {
				if r.Previous != string(oldBytes) || r.PreviousHash != digest([]byte(snapshotDomain+string(oldBytes))) {
					return fail("PREDECESSOR", "predecessor differs")
				}
				ref.PreviousHashes++
			}
		}
		ref.SnapshotHashes++
	} else {
		return fail("METHOD", "unsupported method %s", record.Function)
	}
	if len(record.KV.Writes) != len(expected) {
		return fail("WRITE_SET", "write count differs")
	}
	seen := map[string]bool{}
	for _, write := range record.KV.Writes {
		if write == nil || write.IsDelete || seen[write.Key] {
			return fail("WRITE_SET", "deleted/duplicate write")
		}
		value, ok := expected[write.Key]
		if !ok || !bytes.Equal(value, write.Value) {
			return fail("WRITE_SET", "unexpected/altered write")
		}
		seen[write.Key] = true
	}
	if record.Code == 0 && conflict || record.Code != 0 && !conflict {
		return fail("MVCC_STATUS", "captured flag differs from reconstructed reads")
	}
	if record.Code == 0 {
		if _, present := ref.Expected[r.ID]; present {
			return fail("DUPLICATE_RECEIPT", "duplicate valid receipt")
		}
		ref.Expected[r.ID] = append([]byte{}, record.RawReceipt...)
		for key, data := range expected {
			entry := stateEntry{append([]byte{}, data...), record.Position}
			state[key] = entry
			if history[key] == nil {
				history[key] = map[string]stateEntry{}
			}
			history[key][record.Position.key()] = entry
		}
		ref.Valid++
	} else {
		ref.Invalid[record.TxID] = record
		ref.InvalidCount++
	}
	return nil
}
