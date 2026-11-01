package main

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

type gatewayIssuer struct {
	MSPID             string
	ID                string
	CertificateSHA256 string
}

// The peer authenticates the proposal signer. This additional application
// policy restricts all EAL writes to the configured gateway certificate.
// The binding is compiled into the same chaincode package on every endorser;
// no process-local environment variable participates in authorization.
func requireGatewayWriter(ctx contractapi.TransactionContextInterface) (*gatewayIssuer, error) {
	if gatewayMSPID == "" || len(gatewayCertificateSHA256) != 64 {
		return nil, fmt.Errorf("gateway writer policy is not configured")
	}
	identity := ctx.GetClientIdentity()
	if identity == nil {
		return nil, fmt.Errorf("gateway writer identity is required")
	}
	mspID, err := identity.GetMSPID()
	if err != nil {
		return nil, fmt.Errorf("cannot read gateway MSP identity: %w", err)
	}
	if mspID != gatewayMSPID {
		return nil, fmt.Errorf("gateway writer is not authorized: MSP mismatch")
	}
	certificate, err := identity.GetX509Certificate()
	if err != nil {
		return nil, fmt.Errorf("cannot read gateway signing certificate: %w", err)
	}
	if certificate == nil || len(certificate.Raw) == 0 {
		return nil, fmt.Errorf("gateway writer requires an X.509 signing certificate")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(certificate.Raw))
	if digest != gatewayCertificateSHA256 {
		return nil, fmt.Errorf("gateway writer is not authorized: certificate mismatch")
	}
	id, err := identity.GetID()
	if err != nil {
		return nil, fmt.Errorf("cannot read gateway client identity: %w", err)
	}
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("gateway client identity must not be empty")
	}
	return &gatewayIssuer{MSPID: mspID, ID: id, CertificateSHA256: digest}, nil
}
