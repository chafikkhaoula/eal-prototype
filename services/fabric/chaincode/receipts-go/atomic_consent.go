package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

// This versioned encoding commits to these exact JSON bytes. It is not RFC 8785.
const consentSnapshotDomain = "EAL_CONSENT_POLICY_V1\n"

func consentPolicySnapshot(policy *ConsentPolicy) (string, string, error) {
	data, err := json.Marshal(policy)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(append([]byte(consentSnapshotDomain), data...))
	return string(data), fmt.Sprintf("%x", sum), nil
}

func consentExpectedVersion(value string) (int, error) {
	number, err := strconv.ParseInt(value, 10, 32)
	if err != nil || number < 0 || number >= 2147483647 || strconv.FormatInt(number, 10) != value {
		return 0, fmt.Errorf("expectedVersion must be a canonical non-negative integer below 2147483647")
	}
	return int(number), nil
}

func consentList(value, label string) ([]string, error) {
	var list []string
	if err := json.Unmarshal([]byte(value), &list); err != nil {
		return nil, fmt.Errorf("invalid %s JSON: %w", label, err)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%s must not be empty", label)
	}
	for _, item := range list {
		if strings.TrimSpace(item) == "" {
			return nil, fmt.Errorf("%s contains an empty value", label)
		}
	}
	return list, nil
}

// All preconditions are checked before staging any writes. Reading after PutState
// would return committed state in Fabric, so callers use the constructed policy.
func consentMutationContext(ctx contractapi.TransactionContextInterface, id, patient, expectedText, profile string) (
	*gatewayIssuer, *ConsentPolicy, int, string, error,
) {
	issuer, err := requireGatewayWriter(ctx)
	if err != nil {
		return nil, nil, 0, "", err
	}
	if strings.TrimSpace(id) == "" || strings.TrimSpace(patient) == "" || strings.TrimSpace(profile) == "" {
		return nil, nil, 0, "", fmt.Errorf("receipt id, patientPseudoId and profileVersion are required")
	}
	expected, err := consentExpectedVersion(expectedText)
	if err != nil {
		return nil, nil, 0, "", err
	}
	existing, err := ctx.GetStub().GetState(receiptKey(id))
	if err != nil {
		return nil, nil, 0, "", err
	}
	if existing != nil {
		return nil, nil, 0, "", fmt.Errorf("receipt %s already exists", id)
	}
	currentBytes, err := ctx.GetStub().GetState(consentKey(patient))
	if err != nil {
		return nil, nil, 0, "", err
	}
	var current *ConsentPolicy
	actual := 0
	if currentBytes != nil {
		current = new(ConsentPolicy)
		if err := json.Unmarshal(currentBytes, current); err != nil {
			return nil, nil, 0, "", err
		}
		if current.PatientPseudoID != patient || current.Version < 1 {
			return nil, nil, 0, "", fmt.Errorf("invalid stored consent policy")
		}
		actual = current.Version
	}
	if actual != expected {
		return nil, nil, 0, "", fmt.Errorf("consent version conflict: expected %d, observed %d", expected, actual)
	}
	timestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return nil, nil, 0, "", err
	}
	if timestamp == nil {
		return nil, nil, 0, "", fmt.Errorf("proposal timestamp is required")
	}
	if err := timestamp.CheckValid(); err != nil {
		return nil, nil, 0, "", err
	}
	if ctx.GetStub().GetTxID() == "" {
		return nil, nil, 0, "", fmt.Errorf("transaction id is required")
	}
	return issuer, current, expected, timestamp.AsTime().UTC().Format(time.RFC3339Nano), nil
}

func writeConsentMutation(ctx contractapi.TransactionContextInterface, issuer *gatewayIssuer,
	id, profile, method, event, decision string, previous, policy *ConsentPolicy,
) (*Receipt, error) {
	snapshot, digest, err := consentPolicySnapshot(policy)
	if err != nil {
		return nil, err
	}
	previousJSON, previousHash := "", ""
	if previous != nil {
		previousJSON, previousHash, err = consentPolicySnapshot(previous)
		if err != nil {
			return nil, err
		}
	}
	receipt := &Receipt{
		DocType: "ConsentReceipt", ID: id, PatientPseudoID: policy.PatientPseudoID,
		EventType: event, Decision: decision, ResourceType: strings.Join(policy.ResourceTypes, ","),
		Purpose: policy.Purpose, PolicyVersion: strconv.Itoa(policy.Version), ProfileVersion: profile,
		ValidFrom: policy.ValidFrom, ValidUntil: policy.ValidUntil,
		ValidationPassed: true, TxTimestamp: policy.UpdatedAt, TxID: ctx.GetStub().GetTxID(),
		IssuerMSPID: issuer.MSPID, IssuerID: issuer.ID, IssuerCertSHA256: issuer.CertificateSHA256,
		MutationMethod: method, PolicySnapshotJSON: snapshot, PolicyHash: digest,
		PreviousPolicySnapshotJSON: previousJSON, PreviousPolicyHash: previousHash,
	}
	index, err := ctx.GetStub().CreateCompositeKey(patientTimelineIndex, []string{policy.PatientPseudoID, receipt.TxTimestamp, id})
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(receipt)
	if err != nil {
		return nil, err
	}
	// Any error returns a failed proposal; the peer must not commit its staged RW set.
	if err := ctx.GetStub().PutState(consentKey(policy.PatientPseudoID), []byte(snapshot)); err != nil {
		return nil, err
	}
	if err := ctx.GetStub().PutState(receiptKey(id), data); err != nil {
		return nil, err
	}
	if err := ctx.GetStub().PutState(index, []byte{0}); err != nil {
		return nil, err
	}
	return receipt, nil
}

func (s *SmartContract) UpsertConsentAndCreateReceipt(ctx contractapi.TransactionContextInterface,
	id, patientPseudoId, allowedOrgsJSON, resourceTypesJSON, purpose, enabled, validFrom, validUntil, expectedVersion, profileVersion string,
) (*Receipt, error) {
	issuer, current, expected, timestamp, err := consentMutationContext(ctx, id, patientPseudoId, expectedVersion, profileVersion)
	if err != nil {
		return nil, err
	}
	orgs, err := consentList(allowedOrgsJSON, "allowedOrgs")
	if err != nil {
		return nil, err
	}
	resources, err := consentList(resourceTypesJSON, "resourceTypes")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(purpose) == "" {
		return nil, fmt.Errorf("purpose is required")
	}
	if enabled != "true" && enabled != "false" {
		return nil, fmt.Errorf("enabled must be true or false")
	}
	policy := &ConsentPolicy{DocType: "consentPolicy", PatientPseudoID: patientPseudoId,
		AllowedOrgs: orgs, ResourceTypes: resources, Purpose: purpose, Enabled: enabled == "true",
		ValidFrom: validFrom, ValidUntil: validUntil, Version: expected + 1, UpdatedAt: timestamp}
	event, decision := "CONSENT_UPDATE", "UPDATED"
	if current == nil {
		event, decision = "CONSENT_CREATE", "CREATED"
	}
	return writeConsentMutation(ctx, issuer, id, profileVersion, "UpsertConsentAndCreateReceipt", event, decision, current, policy)
}

func (s *SmartContract) RevokeConsentAndCreateReceipt(ctx contractapi.TransactionContextInterface,
	id, patientPseudoId, expectedVersion, profileVersion string,
) (*Receipt, error) {
	issuer, current, _, timestamp, err := consentMutationContext(ctx, id, patientPseudoId, expectedVersion, profileVersion)
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, fmt.Errorf("consent policy for patient %s does not exist", patientPseudoId)
	}
	if !current.Enabled {
		return nil, fmt.Errorf("consent policy for patient %s is already revoked", patientPseudoId)
	}
	policy := *current
	policy.Version++
	policy.Enabled = false
	policy.UpdatedAt = timestamp
	return writeConsentMutation(ctx, issuer, id, profileVersion, "RevokeConsentAndCreateReceipt", "CONSENT_REVOKE", "REVOKED", current, &policy)
}
