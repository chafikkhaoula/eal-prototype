import copy
import hashlib
import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.clients.fabric import FabricClient
from app.services import atomic_consent as atomic
from app.services import consent_store as store
from fixtures.consent_v1_10 import router

RID = "00000000-0000-4000-8000-000000000001"
PIN = "a" * 64
TX = "b" * 64
INPUT = {"patientPseudoId": "patient-atomic", "allowedOrgs": ["org-A"], "resourceTypes": ["Observation"],
         "purpose": "treatment", "enabled": True, "validFrom": None, "validUntil": None}


def old_policy(version=1, enabled=True):
    return dict(INPUT, docType="consentPolicy", version=version, enabled=enabled,
                validFrom="", validUntil="", updatedAt="2026-11-02T10:00:00Z")


def snapshot(value):
    encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return encoded, hashlib.sha256(b"EAL_CONSENT_POLICY_V1\n" + encoded.encode()).hexdigest()


def committed_receipt(previous=None, revoke=False):
    version = previous["version"] if previous else 0
    policy = old_policy(version+1, not revoke)
    policy["updatedAt"] = "2026-11-02T10:01:00.123Z"
    encoded, digest = snapshot(policy)
    event, decision = (("CONSENT_REVOKE", "REVOKED") if revoke else
                       (("CONSENT_UPDATE", "UPDATED") if previous else ("CONSENT_CREATE", "CREATED")))
    receipt = {"id": RID, "patientPseudoId": INPUT["patientPseudoId"], "docType": "ConsentReceipt",
        "mutationMethod": "RevokeConsentAndCreateReceipt" if revoke else "UpsertConsentAndCreateReceipt",
        "eventType": event, "decision": decision, "policyVersion": str(version+1),
        "profileVersion": atomic.settings.PROFILE_VERSION, "issuerMSPID": atomic.settings.FABRIC_MSP_ID,
        "issuerCertificateSHA256": PIN, "issuerId": "authenticated-gateway", "txId": TX, "validationPassed": True,
        "txTimestamp": policy["updatedAt"], "purpose": policy["purpose"], "resourceType": "Observation",
        "validFrom": "", "validUntil": "", "policySnapshotJSON": encoded, "policyHash": digest}
    if previous:
        receipt["previousPolicySnapshotJSON"], receipt["previousPolicyHash"] = snapshot(previous)
    return receipt


class AtomicConsentTests(unittest.TestCase):
    def setUp(self):
        self.app = FastAPI()
        self.app.include_router(router)
        self.client = TestClient(self.app)
        self.patches = [patch.object(atomic, "_gateway_certificate_hash", return_value=PIN),
                        patch.object(atomic.uuid, "uuid4", return_value=uuid.UUID(RID))]
        for p in self.patches: p.start()

    def tearDown(self):
        for p in reversed(self.patches): p.stop()
        self.client.close()

    def submit(self, previous=None, receipt=None, error=None, revoke=False, query_error=None):
        receipt = receipt if receipt is not None else committed_receipt(previous, revoke)
        with patch.object(store, "get_consent_policy", return_value=previous) as active, \
             patch.object(atomic.fabric_client, "invoke", return_value="", side_effect=error) as invoke, \
             patch.object(atomic.fabric_client, "wait_for_json_query", return_value=receipt, side_effect=query_error) as query:
            response = self.client.post("/consent/revoke" if revoke else "/consent",
                                        json={"patientPseudoId": INPUT["patientPseudoId"]} if revoke else INPUT)
        return response, active, invoke, query

    def test_create_is_one_atomic_submit_and_preserves_api_shape(self):
        response, active, invoke, query = self.submit()
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["policy"]["version"], 1)
        self.assertEqual(body["receipt"]["eventType"], "CONSENT_CREATE")
        self.assertEqual(body["receipt"]["receiptType"], "ConsentReceipt")
        self.assertEqual(body["version"], body["policy"]["version"])
        self.assertEqual(body["updatedAt"], body["receipt"]["txTimestamp"])
        self.assertEqual(active.call_count, invoke.call_count, 1)
        self.assertEqual(invoke.call_args.args[0], "UpsertConsentAndCreateReceipt")
        self.assertEqual(invoke.call_args.args[1][8], "0")
        self.assertEqual(invoke.call_args.kwargs, {"wait_for_event": True})
        self.assertEqual(query.call_args.args, ("ReadReceipt", [RID]))

    def test_update_returns_its_own_receipt_snapshot_without_latest_state_reread(self):
        previous = old_policy(4)
        response, active, invoke, _ = self.submit(previous=previous)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["policy"]["version"], 5)
        self.assertEqual(active.call_count, 1)
        self.assertEqual(invoke.call_args.args[1][8], "4")
        self.assertEqual(response.json()["receipt"]["decision"], "UPDATED")

    def test_revoke_is_one_atomic_submit_with_expected_version(self):
        response, _, invoke, _ = self.submit(previous=old_policy(2), revoke=True)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()["policy"]["enabled"])
        self.assertEqual(response.json()["policy"]["version"], 3)
        self.assertEqual(invoke.call_args.args, ("RevokeConsentAndCreateReceipt", [RID, INPUT["patientPseudoId"], "2", atomic.settings.PROFILE_VERSION]))
        self.assertEqual(invoke.call_count, 1)

    def test_submit_timeout_reconciles_receipt_without_second_write(self):
        response, _, invoke, _ = self.submit(error=TimeoutError("submit response lost"))
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("reconciled", response.json()["fabricResult"])
        self.assertEqual(invoke.call_count, 1)

    def test_unobserved_outcome_is_503_with_stable_receipt_id(self):
        response, _, invoke, _ = self.submit(error=TimeoutError("lost response"), query_error=RuntimeError("receipt not observed"))
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"]["receiptId"], RID)
        self.assertEqual(response.json()["detail"]["code"], "consent_outcome_unknown")
        self.assertEqual(invoke.call_count, 1)

    def test_successful_submit_without_committed_receipt_is_not_success(self):
        response, _, invoke, _ = self.submit(query_error=RuntimeError("not committed"))
        self.assertEqual(response.status_code, 503)
        self.assertEqual(invoke.call_count, 1)

    def test_cas_conflict_and_mvcc_invalidation_are_409_without_retry(self):
        for message in ["consent version conflict: expected 1, observed 2", "transaction invalidated: MVCC_READ_CONFLICT"]:
            with self.subTest(message=message):
                response, _, invoke, query = self.submit(previous=old_policy(), error=RuntimeError(message))
                self.assertEqual(response.status_code, 409)
                self.assertEqual(response.json()["detail"]["receiptId"], RID)
                self.assertEqual(invoke.call_count, 1)
                self.assertEqual(query.call_count, 0)

    def test_receipt_identity_and_operation_fields_are_checked(self):
        for key, value in {"id": "wrong", "patientPseudoId": "other", "docType": "AccessReceipt", "mutationMethod": "CreateReceipt",
                           "eventType": "CONSENT_UPDATE", "decision": "UPDATED", "policyVersion": "999", "profileVersion": "other",
                           "issuerMSPID": "Org2MSP", "issuerCertificateSHA256": "f"*64, "issuerId": "", "txId": "bad",
                           "validationPassed": False}.items():
            with self.subTest(field=key):
                receipt = committed_receipt(); receipt[key] = value
                response, _, _, _ = self.submit(receipt=receipt)
                self.assertEqual(response.status_code, 500, key)

    def test_changed_snapshot_without_matching_hash_is_rejected(self):
        receipt = committed_receipt(); receipt["policySnapshotJSON"] += " "
        response, _, _, _ = self.submit(receipt=receipt)
        self.assertEqual(response.status_code, 500)

    def test_rehashed_wrong_policy_is_rejected(self):
        receipt = committed_receipt(); policy = json.loads(receipt["policySnapshotJSON"]); policy["allowedOrgs"] = ["Org4MSP"]
        receipt["policySnapshotJSON"], receipt["policyHash"] = snapshot(policy)
        response, _, _, _ = self.submit(receipt=receipt)
        self.assertEqual(response.status_code, 500)

    def test_malformed_but_rehashed_snapshot_is_a_server_protocol_failure(self):
        receipt=committed_receipt(); receipt["policySnapshotJSON"]="{"
        receipt["policyHash"]=hashlib.sha256(b"EAL_CONSENT_POLICY_V1\n{").hexdigest()
        response, _, _, _=self.submit(receipt=receipt)
        self.assertEqual(response.status_code,500)

    def test_wrong_previous_policy_is_rejected(self):
        previous = old_policy(); receipt = committed_receipt(previous)
        receipt["previousPolicySnapshotJSON"], receipt["previousPolicyHash"] = snapshot(old_policy(9))
        response, _, _, _ = self.submit(previous=previous, receipt=receipt)
        self.assertEqual(response.status_code, 500)

    def test_missing_previous_hash_is_rejected(self):
        previous=old_policy(); receipt=committed_receipt(previous); receipt.pop("previousPolicyHash")
        response, _, _, _ = self.submit(previous=previous, receipt=receipt)
        self.assertEqual(response.status_code, 500)

    def test_creation_cannot_claim_a_previous_policy(self):
        receipt=committed_receipt(); receipt["previousPolicyHash"]="a"*64
        response, _, _, _=self.submit(receipt=receipt)
        self.assertEqual(response.status_code, 500)

    def test_snapshot_clock_and_receipt_clock_must_agree(self):
        receipt=committed_receipt(); receipt["txTimestamp"]="different"
        response, _, _, _=self.submit(receipt=receipt)
        self.assertEqual(response.status_code, 500)

    def test_disabled_or_missing_policy_cannot_be_revoked(self):
        for previous in [None, old_policy(enabled=False)]:
            with self.subTest(previous=previous):
                response, _, invoke, _=self.submit(previous=previous,revoke=True)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(invoke.call_count,0)

    def test_empty_consent_scope_is_400_without_mutation(self):
        for field in ["allowedOrgs", "resourceTypes"]:
            value=dict(INPUT); value[field]=[]
            with patch.object(atomic.fabric_client,"invoke") as invoke:
                response=self.client.post("/consent",json=value)
            self.assertEqual(response.status_code,400)
            self.assertEqual(invoke.call_count,0)

    def test_invalid_observed_version_never_submits(self):
        for version in [True,-1,"1",2147483647]:
            with self.subTest(version=version), patch.object(atomic.fabric_client,"invoke") as invoke:
                with self.assertRaises(RuntimeError):
                    atomic.mutate_consent_and_receipt(INPUT,old_policy(version))
                self.assertEqual(invoke.call_count,0)

    def test_no_fallback_to_generic_receipt_on_failure(self):
        response, _, invoke, _=self.submit(error=RuntimeError("chaincode failed"),query_error=RuntimeError("missing"))
        self.assertEqual(response.status_code,503)
        self.assertEqual([c.args[0] for c in invoke.call_args_list],["UpsertConsentAndCreateReceipt"])


class FabricEventWaitTests(unittest.TestCase):
    def invoke(self, wait=False, failure=None):
        client=FabricClient()
        peers=[("peer0.org1:7051","/org1/ca"),("peer0.org2:9051","/org2/ca"),("peer0.org3:11051","/org3/ca")]
        with patch.object(client,"_endorsing_peer_pairs",return_value=peers), \
             patch("app.clients.fabric.settings.FABRIC_REQUIRED_ENDORSERS",2), \
             patch.object(client,"_run_peer_command",return_value="ok",side_effect=failure) as run:
            if failure:
                with self.assertRaises(RuntimeError): client.invoke("UpsertConsentAndCreateReceipt",[],wait_for_event=wait)
            else: client.invoke("test",[],wait_for_event=wait)
        return run

    def test_atomic_call_waits_for_validation_event(self):
        run=self.invoke(True); args=run.call_args.args[0]
        self.assertIn("--waitForEvent",args)
        self.assertEqual(args[args.index("--waitForEventTimeout")+1],"45s")

    def test_existing_callers_retain_their_default(self):
        run=self.invoke(False)
        self.assertNotIn("--waitForEvent",run.call_args.args[0])

    def test_mvcc_error_is_not_retried_with_another_subset(self):
        run=self.invoke(True,RuntimeError("MVCC_READ_CONFLICT"))
        self.assertEqual(run.call_count,1)


if __name__=="__main__":
    unittest.main(verbosity=2)
