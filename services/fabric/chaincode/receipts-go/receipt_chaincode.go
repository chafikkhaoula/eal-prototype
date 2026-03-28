package main

import (
"encoding/json"
"fmt"
"strings"

"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

const receiptPrefix = "receipt:"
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
RequestOrg       string `json:"requestOrg"`
ResourceType     string `json:"resourceType"`
Purpose          string `json:"purpose"`
PolicyVersion    string `json:"policyVersion"`
ProfileVersion   string `json:"profileVersion"`
ValidationPassed bool   `json:"validationPassed"`
TxTimestamp      string `json:"txTimestamp"`
}

func receiptKey(id string) string {
return receiptPrefix + id
}

func parseBoolString(value string) bool {
return strings.EqualFold(value, "true")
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

receipt := Receipt{
DocType:          "receipt",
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
ValidationPassed: parseBoolString(validationPassed),
TxTimestamp:      txTimestamp,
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
