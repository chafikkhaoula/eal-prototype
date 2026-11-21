package main

import (
	"crypto/sha256"
	"fmt"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

// GetActorRegistryDigest reports the exact enrollment verified by this package.
// It does not create a patient, grant access or write to Fabric state.
func (s *SmartContract) GetActorRegistryDigest(ctx contractapi.TransactionContextInterface) (string, error) {
	if _, err := requireGatewayWriter(ctx); err != nil {
		return "", err
	}
	registry := trustedActorsJSON
	if s.registryJSON != "" {
		registry = s.registryJSON
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(registry))), nil
}
