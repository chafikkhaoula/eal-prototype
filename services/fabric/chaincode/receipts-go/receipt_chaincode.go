package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

const receiptPrefix = "receipt:"
const consentPrefix = "consent:"
const patientTimelineIndex = "patient~ts~id"

type SmartContract struct {
	contractapi.Contract
}

type Receipt struct {
	DocType          string `json:"docType"`
	ID               string `json:"id"`
	PatientPseudoID  string `json:"patientPseudoId"`
	EventType        string `json:"eventType"`
	BundleCID        string `json:"bundleCID"`
	FileCID          string `json:"fileCID"`
	Decision         string `json:"decision"`
	Reason           string `json:"reason"`
	RequestOrg       string `json:"requestOrg"`
	ResourceType     string `json:"resourceType"`
	Purpose          string `json:"purpose"`
	PolicyVersion    string `json:"policyVersion"`
	ValidFrom        string `json:"validFrom"`
	ValidUntil       string `json:"validUntil"`
	ProfileVersion   string `json:"profileVersion"`
	ValidationPassed bool   `json:"validationPassed"`
	TxTimestamp      string `json:"txTimestamp"`
	TxID             string `json:"txId,omitempty" metadata:",optional"`
	IssuerMSPID      string `json:"issuerMSPID,omitempty" metadata:",optional"`
	IssuerID         string `json:"issuerId,omitempty" metadata:",optional"`
	IssuerCertSHA256 string `json:"issuerCertificateSHA256,omitempty" metadata:",optional"`
	EvaluationMethod string `json:"evaluationMethod,omitempty" metadata:",optional"`
}

type ConsentPolicy struct {
	DocType         string   `json:"docType"`
	PatientPseudoID string   `json:"patientPseudoId"`
	AllowedOrgs     []string `json:"allowedOrgs"`
	ResourceTypes   []string `json:"resourceTypes"`
	Purpose         string   `json:"purpose"`
	Enabled         bool     `json:"enabled"`
	ValidFrom       string   `json:"validFrom"`
	ValidUntil      string   `json:"validUntil"`
	Version         int      `json:"version"`
	UpdatedAt       string   `json:"updatedAt"`
}

func receiptKey(id string) string {
	return receiptPrefix + id
}

func consentKey(patientPseudoId string) string {
	return consentPrefix + patientPseudoId
}

func parseBoolString(value string) bool {
	return strings.EqualFold(value, "true")
}

func receiptDocType(eventType string) (string, error) {
	switch eventType {
	case "FHIR_VALIDATION", "PUBLISH":
		return "PublishReceipt", nil

	case "CONSENT_CREATE", "CONSENT_UPDATE", "CONSENT_REVOKE":
		return "ConsentReceipt", nil

	case "ACCESS_GRANTED", "ACCESS_DENIED":
		return "AccessReceipt", nil

	case "AUDIT_VIEW":
		return "AuditReceipt", nil

	case "CID_ANCHOR", "FILE_CID_ANCHOR", "CID_VERIFY":
		return "IntegrityReceipt", nil

	default:
		return "", fmt.Errorf(
			"unsupported receipt event type %s",
			eventType,
		)
	}
}

func (s *SmartContract) GetActiveConsent(
	ctx contractapi.TransactionContextInterface,
	patientPseudoId string,
) (*ConsentPolicy, error) {
	if patientPseudoId == "" {
		return nil, fmt.Errorf("patientPseudoId is required")
	}

	data, err := ctx.GetStub().GetState(consentKey(patientPseudoId))
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, fmt.Errorf("consent policy for patient %s does not exist", patientPseudoId)
	}

	var policy ConsentPolicy
	if err := json.Unmarshal(data, &policy); err != nil {
		return nil, err
	}

	return &policy, nil
}

func (s *SmartContract) CreateConsent(
	ctx contractapi.TransactionContextInterface,
	patientPseudoId string,
	allowedOrgsJSON string,
	resourceTypesJSON string,
	purpose string,
	enabled string,
	validFrom string,
	validUntil string,
	updatedAt string,
) (*ConsentPolicy, error) {
	if _, err := requireGatewayWriter(ctx); err != nil {
		return nil, err
	}
	if patientPseudoId == "" {
		return nil, fmt.Errorf("patientPseudoId is required")
	}
	if allowedOrgsJSON == "" {
		return nil, fmt.Errorf("allowedOrgs is required")
	}
	if resourceTypesJSON == "" {
		return nil, fmt.Errorf("resourceTypes is required")
	}
	if purpose == "" {
		return nil, fmt.Errorf("purpose is required")
	}
	if updatedAt == "" {
		return nil, fmt.Errorf("updatedAt is required")
	}

	key := consentKey(patientPseudoId)

	existing, err := ctx.GetStub().GetState(key)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, fmt.Errorf("consent policy for patient %s already exists", patientPseudoId)
	}

	var allowedOrgs []string
	if err := json.Unmarshal([]byte(allowedOrgsJSON), &allowedOrgs); err != nil {
		return nil, fmt.Errorf("invalid allowedOrgs JSON: %v", err)
	}
	if len(allowedOrgs) == 0 {
		return nil, fmt.Errorf("allowedOrgs must not be empty")
	}

	var resourceTypes []string
	if err := json.Unmarshal([]byte(resourceTypesJSON), &resourceTypes); err != nil {
		return nil, fmt.Errorf("invalid resourceTypes JSON: %v", err)
	}
	if len(resourceTypes) == 0 {
		return nil, fmt.Errorf("resourceTypes must not be empty")
	}

	policy := ConsentPolicy{
		DocType:         "consentPolicy",
		PatientPseudoID: patientPseudoId,
		AllowedOrgs:     allowedOrgs,
		ResourceTypes:   resourceTypes,
		Purpose:         purpose,
		Enabled:         parseBoolString(enabled),
		ValidFrom:       validFrom,
		ValidUntil:      validUntil,
		Version:         1,
		UpdatedAt:       updatedAt,
	}

	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return nil, err
	}

	if err := ctx.GetStub().PutState(key, policyJSON); err != nil {
		return nil, err
	}

	return &policy, nil
}

func (s *SmartContract) UpdateConsent(
	ctx contractapi.TransactionContextInterface,
	patientPseudoId string,
	allowedOrgsJSON string,
	resourceTypesJSON string,
	purpose string,
	enabled string,
	validFrom string,
	validUntil string,
	updatedAt string,
) (*ConsentPolicy, error) {
	if _, err := requireGatewayWriter(ctx); err != nil {
		return nil, err
	}
	if patientPseudoId == "" {
		return nil, fmt.Errorf("patientPseudoId is required")
	}
	if allowedOrgsJSON == "" {
		return nil, fmt.Errorf("allowedOrgs is required")
	}
	if resourceTypesJSON == "" {
		return nil, fmt.Errorf("resourceTypes is required")
	}
	if purpose == "" {
		return nil, fmt.Errorf("purpose is required")
	}
	if updatedAt == "" {
		return nil, fmt.Errorf("updatedAt is required")
	}

	current, err := s.GetActiveConsent(ctx, patientPseudoId)
	if err != nil {
		return nil, err
	}

	var allowedOrgs []string
	if err := json.Unmarshal([]byte(allowedOrgsJSON), &allowedOrgs); err != nil {
		return nil, fmt.Errorf("invalid allowedOrgs JSON: %v", err)
	}
	if len(allowedOrgs) == 0 {
		return nil, fmt.Errorf("allowedOrgs must not be empty")
	}

	var resourceTypes []string
	if err := json.Unmarshal([]byte(resourceTypesJSON), &resourceTypes); err != nil {
		return nil, fmt.Errorf("invalid resourceTypes JSON: %v", err)
	}
	if len(resourceTypes) == 0 {
		return nil, fmt.Errorf("resourceTypes must not be empty")
	}

	updated := ConsentPolicy{
		DocType:         "consentPolicy",
		PatientPseudoID: patientPseudoId,
		AllowedOrgs:     allowedOrgs,
		ResourceTypes:   resourceTypes,
		Purpose:         purpose,
		Enabled:         parseBoolString(enabled),
		ValidFrom:       validFrom,
		ValidUntil:      validUntil,
		Version:         current.Version + 1,
		UpdatedAt:       updatedAt,
	}

	updatedJSON, err := json.Marshal(updated)
	if err != nil {
		return nil, err
	}

	if err := ctx.GetStub().PutState(consentKey(patientPseudoId), updatedJSON); err != nil {
		return nil, err
	}

	return &updated, nil
}

func (s *SmartContract) RevokeConsent(
	ctx contractapi.TransactionContextInterface,
	patientPseudoId string,
	updatedAt string,
) (*ConsentPolicy, error) {
	if _, err := requireGatewayWriter(ctx); err != nil {
		return nil, err
	}
	if patientPseudoId == "" {
		return nil, fmt.Errorf("patientPseudoId is required")
	}
	if updatedAt == "" {
		return nil, fmt.Errorf("updatedAt is required")
	}

	current, err := s.GetActiveConsent(ctx, patientPseudoId)
	if err != nil {
		return nil, err
	}

	if !current.Enabled {
		return nil, fmt.Errorf("consent policy for patient %s is already revoked", patientPseudoId)
	}

	revoked := ConsentPolicy{
		DocType:         "consentPolicy",
		PatientPseudoID: current.PatientPseudoID,
		AllowedOrgs:     current.AllowedOrgs,
		ResourceTypes:   current.ResourceTypes,
		Purpose:         current.Purpose,
		Enabled:         false,
		ValidFrom:       current.ValidFrom,
		ValidUntil:      current.ValidUntil,
		Version:         current.Version + 1,
		UpdatedAt:       updatedAt,
	}

	revokedJSON, err := json.Marshal(revoked)
	if err != nil {
		return nil, err
	}

	if err := ctx.GetStub().PutState(consentKey(patientPseudoId), revokedJSON); err != nil {
		return nil, err
	}

	return &revoked, nil
}

func containsString(
	values []string,
	expected string,
) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}

	return false
}

func parseConsentTime(
	value string,
) (*time.Time, error) {
	value = strings.TrimSpace(value)

	if value == "" {
		return nil, nil
	}

	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
		"2006-01-02",
	}

	for _, layout := range layouts {
		parsed, err := time.Parse(
			layout,
			value,
		)

		if err == nil {
			utcValue := parsed.UTC()
			return &utcValue, nil
		}
	}

	return nil, fmt.Errorf(
		"invalid consent time value %s",
		value,
	)
}

func evaluateConsentPolicy(
	policy *ConsentPolicy,
	requestOrg string,
	resourceType string,
	purpose string,
	now time.Time,
) (string, string, string, error) {
	if !policy.Enabled {
		return "DENIED",
			"ACCESS_DENIED",
			"Policy disabled",
			nil
	}

	validFrom, err := parseConsentTime(
		policy.ValidFrom,
	)
	if err != nil {
		return "", "", "", err
	}

	validUntil, err := parseConsentTime(
		policy.ValidUntil,
	)
	if err != nil {
		return "", "", "", err
	}

	if validFrom != nil &&
		now.Before(*validFrom) {
		return "DENIED",
			"ACCESS_DENIED",
			"Policy not yet active",
			nil
	}

	if validUntil != nil &&
		now.After(*validUntil) {
		return "DENIED",
			"ACCESS_DENIED",
			"Policy expired",
			nil
	}

	if len(policy.AllowedOrgs) > 0 &&
		!containsString(
			policy.AllowedOrgs,
			requestOrg,
		) {
		return "DENIED",
			"ACCESS_DENIED",
			"Requesting organization not allowed",
			nil
	}

	if len(policy.ResourceTypes) > 0 &&
		!containsString(
			policy.ResourceTypes,
			resourceType,
		) {
		return "DENIED",
			"ACCESS_DENIED",
			"Resource type not allowed",
			nil
	}

	if policy.Purpose != "" &&
		purpose != policy.Purpose {
		return "DENIED",
			"ACCESS_DENIED",
			"Purpose not allowed",
			nil
	}

	return "GRANTED",
		"ACCESS_GRANTED",
		"Allowed by policy",
		nil
}

func (s *SmartContract) EvaluateAccessAndCreateReceipt(
	ctx contractapi.TransactionContextInterface,
	id string,
	patientPseudoId string,
	requestOrg string,
	resourceType string,
	purpose string,
	profileVersion string,
) (*Receipt, error) {
	issuer, err := requireGatewayWriter(ctx)
	if err != nil {
		return nil, err
	}
	if id == "" {
		return nil, fmt.Errorf(
			"id is required",
		)
	}

	if patientPseudoId == "" {
		return nil, fmt.Errorf(
			"patientPseudoId is required",
		)
	}

	if requestOrg == "" {
		return nil, fmt.Errorf(
			"requestOrg is required",
		)
	}

	if resourceType == "" {
		return nil, fmt.Errorf(
			"resourceType is required",
		)
	}

	if purpose == "" {
		return nil, fmt.Errorf(
			"purpose is required",
		)
	}

	if profileVersion == "" {
		return nil, fmt.Errorf(
			"profileVersion is required",
		)
	}

	exists, err := s.ReceiptExists(
		ctx,
		id,
	)
	if err != nil {
		return nil, err
	}

	if exists {
		return nil, fmt.Errorf(
			"receipt %s already exists",
			id,
		)
	}

	policy, err := s.GetActiveConsent(
		ctx,
		patientPseudoId,
	)
	if err != nil {
		return nil, err
	}

	txTimestamp, err := ctx.GetStub().
		GetTxTimestamp()
	if err != nil {
		return nil, err
	}

	evaluationTime := time.Unix(
		txTimestamp.Seconds,
		int64(txTimestamp.Nanos),
	).UTC()

	decision, eventType, reason, err :=
		evaluateConsentPolicy(
			policy,
			requestOrg,
			resourceType,
			purpose,
			evaluationTime,
		)
	if err != nil {
		return nil, err
	}

	receipt := Receipt{
		DocType:          "AccessReceipt",
		ID:               id,
		PatientPseudoID:  patientPseudoId,
		EventType:        eventType,
		BundleCID:        "",
		FileCID:          "",
		Decision:         decision,
		Reason:           reason,
		RequestOrg:       requestOrg,
		ResourceType:     resourceType,
		Purpose:          purpose,
		PolicyVersion:    strconv.Itoa(policy.Version),
		ValidFrom:        policy.ValidFrom,
		ValidUntil:       policy.ValidUntil,
		ProfileVersion:   profileVersion,
		ValidationPassed: true,
		TxID:             ctx.GetStub().GetTxID(),
		IssuerMSPID:      issuer.MSPID,
		IssuerID:         issuer.ID,
		IssuerCertSHA256: issuer.CertificateSHA256,
		EvaluationMethod: "EvaluateAccessAndCreateReceipt",
		TxTimestamp: evaluationTime.Format(
			time.RFC3339Nano,
		),
	}

	receiptJSON, err := json.Marshal(
		receipt,
	)
	if err != nil {
		return nil, err
	}

	if err := ctx.GetStub().PutState(
		receiptKey(id),
		receiptJSON,
	); err != nil {
		return nil, err
	}

	indexKey, err := ctx.GetStub().
		CreateCompositeKey(
			patientTimelineIndex,
			[]string{
				patientPseudoId,
				receipt.TxTimestamp,
				id,
			},
		)
	if err != nil {
		return nil, err
	}

	if err := ctx.GetStub().PutState(
		indexKey,
		[]byte{0},
	); err != nil {
		return nil, err
	}

	return &receipt, nil
}

func (s *SmartContract) ReceiptExists(ctx contractapi.TransactionContextInterface, id string) (bool, error) {
	data, err := ctx.GetStub().GetState(receiptKey(id))
	if err != nil {
		return false, err
	}
	return data != nil, nil
}

func (s *SmartContract) CreateReceipt(
	ctx contractapi.TransactionContextInterface,
	id string,
	patientPseudoId string,
	eventType string,
	bundleCID string,
	fileCID string,
	decision string,
	requestOrg string,
	resourceType string,
	purpose string,
	policyVersion string,
	profileVersion string,
	validationPassed string,
	txTimestamp string,
) error {
	// Access decisions must be computed from the ledger policy, including for
	// the trusted gateway. Caller-supplied decisions cannot create AccessReceipts.
	if eventType == "ACCESS_GRANTED" || eventType == "ACCESS_DENIED" ||
		decision == "GRANTED" || decision == "DENIED" {
		return fmt.Errorf("access receipts and decisions require EvaluateAccessAndCreateReceipt")
	}
	issuer, err := requireGatewayWriter(ctx)
	if err != nil {
		return err
	}
	if id == "" {
		return fmt.Errorf("id is required")
	}
	if patientPseudoId == "" {
		return fmt.Errorf("patientPseudoId is required")
	}
	if eventType == "" {
		return fmt.Errorf("eventType is required")
	}
	if policyVersion == "" {
		return fmt.Errorf("policyVersion is required")
	}
	if profileVersion == "" {
		return fmt.Errorf("profileVersion is required")
	}
	if txTimestamp == "" {
		return fmt.Errorf("txTimestamp is required")
	}

	exists, err := s.ReceiptExists(ctx, id)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("receipt %s already exists", id)
	}

	docType, err := receiptDocType(eventType)
	if err != nil {
		return err
	}

	parsedValidationPassed := parseBoolString(
		validationPassed,
	)

	if eventType == "PUBLISH" {
		if !parsedValidationPassed {
			return fmt.Errorf(
				"PUBLISH requires successful FHIR validation",
			)
		}

		if strings.TrimSpace(bundleCID) == "" &&
			strings.TrimSpace(fileCID) == "" {
			return fmt.Errorf(
				"PUBLISH requires bundleCID or fileCID",
			)
		}
	}

	receipt := Receipt{
		DocType:          docType,
		ID:               id,
		PatientPseudoID:  patientPseudoId,
		EventType:        eventType,
		BundleCID:        bundleCID,
		FileCID:          fileCID,
		Decision:         decision,
		RequestOrg:       requestOrg,
		ResourceType:     resourceType,
		Purpose:          purpose,
		PolicyVersion:    policyVersion,
		ProfileVersion:   profileVersion,
		ValidationPassed: parsedValidationPassed,
		TxTimestamp:      txTimestamp,
		TxID:             ctx.GetStub().GetTxID(),
		IssuerMSPID:      issuer.MSPID,
		IssuerID:         issuer.ID,
		IssuerCertSHA256: issuer.CertificateSHA256,
	}

	receiptJSON, err := json.Marshal(receipt)
	if err != nil {
		return err
	}

	if err := ctx.GetStub().PutState(receiptKey(id), receiptJSON); err != nil {
		return err
	}

	indexKey, err := ctx.GetStub().CreateCompositeKey(patientTimelineIndex, []string{
		patientPseudoId,
		txTimestamp,
		id,
	})
	if err != nil {
		return err
	}

	return ctx.GetStub().PutState(indexKey, []byte{0})
}

func (s *SmartContract) ReadReceipt(ctx contractapi.TransactionContextInterface, id string) (*Receipt, error) {
	data, err := ctx.GetStub().GetState(receiptKey(id))
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, fmt.Errorf("receipt %s does not exist", id)
	}

	var receipt Receipt
	if err := json.Unmarshal(data, &receipt); err != nil {
		return nil, err
	}

	return &receipt, nil
}

func (s *SmartContract) GetPatientTimeline(ctx contractapi.TransactionContextInterface, patientPseudoId string) ([]*Receipt, error) {
	if patientPseudoId == "" {
		return nil, fmt.Errorf("patientPseudoId is required")
	}

	resultsIterator, err := ctx.GetStub().GetStateByPartialCompositeKey(patientTimelineIndex, []string{patientPseudoId})
	if err != nil {
		return nil, err
	}
	defer resultsIterator.Close()

	var receipts []*Receipt

	for resultsIterator.HasNext() {
		queryResult, err := resultsIterator.Next()
		if err != nil {
			return nil, err
		}

		_, parts, err := ctx.GetStub().SplitCompositeKey(queryResult.Key)
		if err != nil {
			return nil, err
		}
		if len(parts) != 3 {
			return nil, fmt.Errorf("invalid composite key structure")
		}

		id := parts[2]
		receipt, err := s.ReadReceipt(ctx, id)
		if err != nil {
			return nil, err
		}
		receipts = append(receipts, receipt)
	}

	return receipts, nil
}

func main() {
	chaincode, err := contractapi.NewChaincode(&SmartContract{})
	if err != nil {
		panic(fmt.Sprintf("failed to create chaincode: %v", err))
	}

	if err := chaincode.Start(); err != nil {
		panic(fmt.Sprintf("failed to start chaincode: %v", err))
	}
}
