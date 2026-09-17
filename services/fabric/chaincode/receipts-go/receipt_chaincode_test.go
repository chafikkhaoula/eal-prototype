package main

import (
	"encoding/json"
	"testing"
	"time"
)

func validConsentPolicyForTest() *ConsentPolicy {
	return &ConsentPolicy{
		DocType:         "ConsentPolicy",
		PatientPseudoID: "patient-test",
		AllowedOrgs:     []string{"Org1MSP"},
		ResourceTypes:   []string{"Observation"},
		Purpose:         "TREATMENT",
		Enabled:         true,
		ValidFrom:       "2026-01-01T00:00:00Z",
		ValidUntil:      "2026-12-31T23:59:59Z",
		Version:         7,
		UpdatedAt:       "2026-01-01T00:00:00Z",
	}
}

func TestEvaluateConsentPolicyDecisionMatrix(t *testing.T) {
	inRange := time.Date(
		2026, 6, 1, 12, 0, 0, 0, time.UTC,
	)

	tests := []struct {
		name         string
		mutate       func(*ConsentPolicy)
		requestOrg   string
		resourceType string
		purpose      string
		now          time.Time
		wantDecision string
		wantEvent    string
		wantReason   string
		wantError    bool
	}{
		{
			name:         "grant matching request",
			requestOrg:   "Org1MSP",
			resourceType: "Observation",
			purpose:      "TREATMENT",
			now:          inRange,
			wantDecision: "GRANTED",
			wantEvent:    "ACCESS_GRANTED",
			wantReason:   "Allowed by policy",
		},
		{
			name: "deny disabled policy",
			mutate: func(policy *ConsentPolicy) {
				policy.Enabled = false
			},
			requestOrg:   "Org1MSP",
			resourceType: "Observation",
			purpose:      "TREATMENT",
			now:          inRange,
			wantDecision: "DENIED",
			wantEvent:    "ACCESS_DENIED",
			wantReason:   "Policy disabled",
		},
		{
			name:         "deny before activation",
			requestOrg:   "Org1MSP",
			resourceType: "Observation",
			purpose:      "TREATMENT",
			now: time.Date(
				2025, 12, 31, 23, 59, 59, 0, time.UTC,
			),
			wantDecision: "DENIED",
			wantEvent:    "ACCESS_DENIED",
			wantReason:   "Policy not yet active",
		},
		{
			name:         "deny after expiry",
			requestOrg:   "Org1MSP",
			resourceType: "Observation",
			purpose:      "TREATMENT",
			now: time.Date(
				2027, 1, 1, 0, 0, 0, 0, time.UTC,
			),
			wantDecision: "DENIED",
			wantEvent:    "ACCESS_DENIED",
			wantReason:   "Policy expired",
		},
		{
			name:         "deny organization",
			requestOrg:   "Org2MSP",
			resourceType: "Observation",
			purpose:      "TREATMENT",
			now:          inRange,
			wantDecision: "DENIED",
			wantEvent:    "ACCESS_DENIED",
			wantReason:   "Requesting organization not allowed",
		},
		{
			name:         "deny resource type",
			requestOrg:   "Org1MSP",
			resourceType: "Condition",
			purpose:      "TREATMENT",
			now:          inRange,
			wantDecision: "DENIED",
			wantEvent:    "ACCESS_DENIED",
			wantReason:   "Resource type not allowed",
		},
		{
			name:         "deny purpose",
			requestOrg:   "Org1MSP",
			resourceType: "Observation",
			purpose:      "RESEARCH",
			now:          inRange,
			wantDecision: "DENIED",
			wantEvent:    "ACCESS_DENIED",
			wantReason:   "Purpose not allowed",
		},
		{
			name:         "grant at activation boundary",
			requestOrg:   "Org1MSP",
			resourceType: "Observation",
			purpose:      "TREATMENT",
			now: time.Date(
				2026, 1, 1, 0, 0, 0, 0, time.UTC,
			),
			wantDecision: "GRANTED",
			wantEvent:    "ACCESS_GRANTED",
			wantReason:   "Allowed by policy",
		},
		{
			name: "reject invalid policy timestamp",
			mutate: func(policy *ConsentPolicy) {
				policy.ValidFrom = "invalid-time"
			},
			requestOrg:   "Org1MSP",
			resourceType: "Observation",
			purpose:      "TREATMENT",
			now:          inRange,
			wantError:    true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy := validConsentPolicyForTest()

			if test.mutate != nil {
				test.mutate(policy)
			}

			decision, eventType, reason, err :=
				evaluateConsentPolicy(
					policy,
					test.requestOrg,
					test.resourceType,
					test.purpose,
					test.now,
				)

			if test.wantError {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}

			if err != nil {
				t.Fatalf(
					"unexpected error: %v",
					err,
				)
			}

			if decision != test.wantDecision ||
				eventType != test.wantEvent ||
				reason != test.wantReason {
				t.Fatalf(
					"got (%q, %q, %q), want (%q, %q, %q)",
					decision,
					eventType,
					reason,
					test.wantDecision,
					test.wantEvent,
					test.wantReason,
				)
			}
		})
	}
}

func TestReceiptJSONUsesCanonicalBundleCID(
	t *testing.T,
) {
	encoded, err := json.Marshal(Receipt{
		BundleCID: "bafy-test-cid",
	})
	if err != nil {
		t.Fatalf("marshal receipt: %v", err)
	}

	var payload map[string]any

	if err := json.Unmarshal(
		encoded,
		&payload,
	); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}

	if payload["bundleCID"] != "bafy-test-cid" {
		t.Fatalf(
			"unexpected bundleCID: %v",
			payload["bundleCID"],
		)
	}

	if _, exists := payload["cid"]; exists {
		t.Fatal(
			"raw ledger receipt must not expose a second cid field",
		)
	}
}
