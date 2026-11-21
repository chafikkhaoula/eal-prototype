package main

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestActorRegistryDigestMatchesEnrollmentWithoutLedgerWrite(t *testing.T) {
	contract, ctx, stub, _ := signedFixture(t)
	got, err := contract.GetActorRegistryDigest(ctx)
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(contract.registryJSON)))
	if err != nil || got != want {
		t.Fatalf("registry digest = %q, %v; want %q", got, err, want)
	}
	if len(stub.writes) != 0 {
		t.Fatal("a registry query must not write to the ledger")
	}
}
