"""Acceptance client boundaries; these fixtures are not live Fabric evidence."""
import base64
import copy
from contextlib import redirect_stdout
from datetime import datetime, timezone
import io
from http.client import IncompleteRead
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from scripts.security import accept_signed_workflows_v2 as module
from scripts.security import signed_client


def response(status, body):
    raw = json.dumps(body, separators=(",", ":")).encode()
    return {"httpStatus": status, "body": copy.deepcopy(body), "jsonObject": True,
            "rawSHA256": module.digest(raw), "rawBase64": base64.b64encode(raw).decode()}


class ModelTransport:
    """Small independent state model for checking client plans and recovery."""
    def __init__(self, actors, patient, profile, context):
        self.actors, self.patient, self.profile, self.context = actors, patient, profile, context
        self.policy, self.receipts, self.posts = None, {}, []
        self.lose_create_reply = False

    def request(self, method, route, payload=None, token=None):
        actor_id = token.removeprefix("PRIVATE-TOKEN-") if token else None
        if method == "GET":
            if route.startswith("/audit/"): return response(200, {"receipts": list(self.receipts.values())})
            if route.startswith("/consent/active/"): return response(200, {"policy": self.policy, "version": self.policy["version"] if self.policy else 0})
            if route.startswith("/requests/"):
                row = self.receipts.get(route.rsplit("/", 1)[-1])
                if row is None: return response(404, {"detail": {"status": "not_observed"}})
                if row.get("actorId") != actor_id: return response(403, {"detail": "Receipt belongs to another actor"})
                return response(200, {"status": "committed", "receiptId": row["id"], "receipt": row})
            raise AssertionError("Unexpected GET")
        self.posts.append((route, copy.deepcopy(payload)))
        actor = self.actors[actor_id]
        issuer = {"issuerMSPID": self.context["gatewayMSP"], "issuerCertificateSHA256": self.context["gatewayCertificateSHA256"], "issuerId": "gateway"}
        if route == "/publish-event":
            row = {"id": "synthetic-publication", "docType": "PublishReceipt", "eventType": "PUBLISH", "resourceType": "Observation",
                "patientPseudoId": self.patient, "profileVersion": self.profile, "bundleCID": "bafySyntheticFixture",
                "validationPassed": True, "policyVersion": "0", "purpose": "treatment", "txId": "1" * 64, **issuer}
            self.receipts[row["id"]] = row
            return response(200, {"status": "committed", "receipt": row, "bundleCID": row["bundleCID"],
                "validationPassed": True, "submittedToFhir": True,
                "transactionResponse": {"resourceType": "Bundle", "type": "transaction-response",
                    "entry": [{"response": {"status": "201 Created"}}, {"response": {"status": "201 Created"}}]}})
        body = json.loads(payload["body"]); params = body["parameters"]
        operation = body["operation"]
        required = {"ACCESS_EVALUATE": {"publishReceiptId", "targetPart", "purpose"},
            "CONSENT_UPSERT": {"allowedOrgs", "resourceTypes", "purpose", "enabled", "validFrom", "validUntil", "expectedVersion"},
            "CONSENT_REVOKE": {"expectedVersion"}}
        if set(params) != required[operation]: return response(400, {"detail": {"code": "request_rejected"}})
        if actor["role"] == "Clinician": return response(403, {"detail": "Role is not allowed"})
        if body["actorId"] != actor_id or body["patientPseudoId"] != self.patient:
            return response(403, {"detail": {"code": "invalid_actor_proof"}})
        public = serialization.load_der_public_key(signed_client.unb64(actor["publicKeySPKI"]))
        raw = signed_client.unb64(payload["signature"])
        try:
            public.verify(utils.encode_dss_signature(int.from_bytes(raw[:32]), int.from_bytes(raw[32:])),
                          b"EAL_SIGNED_REQUEST_V1\n" + payload["body"].encode(), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature: return response(403, {"detail": {"code": "invalid_actor_proof"}})
        rid = "signed-" + module.digest((actor_id + "\0" + body["requestId"]).encode())
        if rid in self.receipts: return response(200, {"status": "committed", "receiptId": rid, "receipt": self.receipts[rid]})
        if operation == "ACCESS_EVALUATE":
            published = self.receipts.get(params["publishReceiptId"])
            if published is None: return response(404, {"detail": {"code": "target_not_found"}})
            if published["docType"] != "PublishReceipt" or params["targetPart"] != "bundle":
                return response(400, {"detail": {"code": "request_rejected"}})
        elif params["expectedVersion"] != (self.policy["version"] if self.policy else 0):
            return response(409, {"detail": {"code": "policy_conflict"}})
        at = datetime.now(timezone.utc).isoformat()
        previous = copy.deepcopy(self.policy)
        if operation == "CONSENT_UPSERT":
            self.policy = {k: v for k, v in params.items() if k != "expectedVersion"}
            self.policy.update({"docType": "consentPolicy", "patientPseudoId": self.patient,
                                "version": params["expectedVersion"] + 1, "updatedAt": at})
            event, decision, method = ("CONSENT_CREATE", "CREATED", "SignedConsentUpsertV2") if previous is None else ("CONSENT_UPDATE", "UPDATED", "SignedConsentUpsertV2")
        elif operation == "CONSENT_REVOKE":
            self.policy = {**self.policy, "enabled": False, "version": self.policy["version"] + 1, "updatedAt": at}
            event, decision, method = "CONSENT_REVOKE", "REVOKED", "SignedConsentRevokeV2"
        else:
            decision, reason = "GRANTED", "Allowed by policy"
            if not self.policy["enabled"]: decision, reason = "DENIED", "Policy disabled"
            elif actor["organization"] not in self.policy["allowedOrgs"]: decision, reason = "DENIED", "Requesting organization not allowed"
            elif params["purpose"] != self.policy["purpose"]: decision, reason = "DENIED", "Purpose not allowed"
            event, method = ("ACCESS_GRANTED" if decision == "GRANTED" else "ACCESS_DENIED"), "EvaluatePublishedAccessV2"
        snapshot = json.dumps(self.policy, sort_keys=True, separators=(",", ":"))
        row = {"id": rid, "evidenceVersion": "EAL_EVIDENCE_V2", "signedRequestJSON": payload["body"], "actorSignature": payload["signature"],
            "actorId": actor_id, "actorOrg": actor["organization"], "actorRole": actor["role"],
            "actorKeySHA256": module.digest(signed_client.unb64(actor["publicKeySPKI"])), "registrySHA256": self.context["registrySHA256"],
            "requestId": body["requestId"], "patientPseudoId": self.patient, "profileVersion": self.profile, "validationPassed": True,
            "txId": module.digest(rid.encode()), "txTimestamp": at, "eventType": event, "decision": decision,
            "policyVersion": str(self.policy["version"]), "policySnapshotJSON": snapshot, "policyHash": module.digest(module.POLICY_DOMAIN + snapshot.encode()),
            "validFrom": self.policy["validFrom"], "validUntil": self.policy["validUntil"],
            "resourceType": "Observation", "purpose": self.policy["purpose"], **issuer}
        if operation == "ACCESS_EVALUATE":
            row.update({"docType": "AccessReceipt", "evaluationMethod": method, "requestOrg": actor["organization"],
                        "publishReceiptId": published["id"], "targetCID": published["bundleCID"], "purpose": params["purpose"], "reason": reason})
        else:
            row.update({"docType": "ConsentReceipt", "mutationMethod": method})
            if previous:
                old = json.dumps(previous, sort_keys=True, separators=(",", ":"))
                row.update({"previousPolicySnapshotJSON": old, "previousPolicyHash": module.digest(module.POLICY_DOMAIN + old.encode())})
        self.receipts[rid] = row
        if operation == "CONSENT_UPSERT" and not previous and self.lose_create_reply:
            return response(503, {"detail": {"code": "outcome_unknown", "receiptId": rid}})
        return response(200, {"status": "committed", "receiptId": rid, "receipt": row})


class AcceptanceBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(); self.root = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        run = self.run = module.Acceptance.__new__(module.Acceptance)
        run.private, run.public = self.root / "private", self.root / "public"
        run.private.mkdir(mode=0o700); run.public.mkdir(mode=0o700)
        run.path = run.private / "journal.json"
        run.state = {"cases": {}, "firstBlock": 10, "validFrom": "2020-01-01T00:00:00+00:00", "validUntil": "2099-01-01T00:00:00+00:00"}
        run.profile, run.patient = "fixture-profile", "synthetic-patient"
        run.activation_sha, run.activation_path = "a" * 64, self.root / "activation.json"
        run.execution = "fixture-execution"
        run.context = {"registrySHA256": "b" * 64, "gatewayMSP": "Org1MSP", "gatewayCertificateSHA256": "c" * 64}
        run.roles = {role: role for role in ("Clinician", "ConsentManager", "Auditor", "Admin", "RequesterA", "RequesterB")}
        run.keys, run.actors, run.tokens, run.secrets = {}, {}, {}, ["PRIVATE-PASSWORD-DO-NOT-EXPORT"]
        run.signer = signed_client
        for label in run.roles:
            private = ec.generate_private_key(ec.SECP256R1()); run.keys[label] = private
            public = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            run.actors[label] = {"actorId": label, "role": "Requester" if label.startswith("Requester") else label,
                "organization": "org-B" if label == "RequesterB" else "org-A", "patients": [run.patient], "publicKeySPKI": signed_client.b64(public)}
            run.tokens[label] = "PRIVATE-TOKEN-" + label; run.secrets.append(run.tokens[label])
        run.transport = self.model = ModelTransport(run.actors, run.patient, run.profile, run.context)
        run.preflight = lambda: None
        run.probe = lambda mode: {"heights": {p[0]: 20 for p in module.preparation.PEERS}}
        def call(step, args, **kwargs):
            self.assertEqual(step, "capture-seven-peers")
            # Explicitly synthetic bytes: the client must leave native audit pending.
            blocks = [{"number": i, "protobufBase64": "FIXTURE_NOT_A_FABRIC_BLOCK"} for i in range(10, 20)]
            value = {"schema": "EAL_LEDGER_WINDOW_V2", "blocks": blocks,
                "peerBlocks": {p[0]: blocks for p in module.preparation.PEERS},
                "exports": {p[0]: list(self.model.receipts.values()) for p in module.preparation.PEERS}}
            return "CAPTURED_PEER=fixture\n" + json.dumps(value)
        run.calls = Mock(); run.calls.run.side_effect = call

    def silence(self): return redirect_stdout(io.StringIO())

    def first_case(self):
        params = {"allowedOrgs": ["org-A"], "resourceTypes": ["Observation"], "purpose": "treatment", "enabled": True,
            "validFrom": self.run.state["validFrom"], "validUntil": self.run.state["validUntil"], "expectedVersion": 0}
        envelope = signed_client.sign(self.run.keys["ConsentManager"], "ConsentManager", "CONSENT_UPSERT", self.run.patient, params, self.run.profile)
        return {"name": "consent_create", "kind": "positive", "signer": "ConsentManager", "session": "ConsentManager",
            "route": "/consent", "payload": envelope, "receiptId": module.observed_receipt_id(envelope),
            "expect": {"version": 1, "decision": "CREATED", "event": "CONSENT_CREATE"}}

    def test_full_client_matrix_has_twenty_posts_ten_receipts_and_no_fabric_audit_claim(self):
        with self.silence():
            self.run.execute(); self.assertEqual(self.run.finish(), 0)
        self.assertEqual(len(self.model.posts), 20)
        self.assertEqual(len(self.model.receipts), 10)
        self.assertEqual(self.model.policy["version"], 3)
        self.assertIs(self.model.policy["enabled"], False)
        summary = json.loads(next(self.run.public.glob("SUMMARY-*.json")).read_text())
        self.assertEqual(summary["result"], "PASS")
        self.assertEqual(summary["nativeVerifier"], "PENDING_INDEPENDENT_RAW_ARCHIVE_REVIEW")
        archive = Path(self.run.state["completedArchive"]["path"])
        with zipfile.ZipFile(archive) as value:
            all_bytes = b"".join(value.read(name) for name in value.namelist())
        for secret in self.run.secrets: self.assertNotIn(secret.encode(), all_bytes)

    def test_lost_reply_is_read_only_reconciled_and_original_http_503_remains_in_evidence(self):
        self.model.lose_create_reply = True
        with self.silence(): self.run.execute(); self.run.finish()
        case = self.run.state["cases"]["consent_create"]
        self.assertEqual(case["response"]["httpStatus"], 503)
        self.assertEqual(case["reconciliationResponse"]["httpStatus"], 200)
        self.assertTrue(case["reconciled"])
        self.assertEqual(len(self.model.posts), 20)
        summary = json.loads(next(self.run.public.glob("SUMMARY-*.json")).read_text())
        self.assertEqual(summary["result"], "COMPLETE_WITH_RECONCILIATION")

    def test_unresolved_sent_intent_is_never_broadcast_again(self):
        case = self.first_case(); case["intentRecorded"] = True
        self.run.state["cases"][case["name"]] = case; self.run.save()
        self.run.event({"stage": "intent", "case": case["name"], "request": case})
        for _ in range(2):
            with self.assertRaisesRegex(module.preparation.PreparationError, "UNRESOLVED_SIGNED_OUTCOME"):
                self.run.run_case(case)
        self.assertEqual(self.model.posts, [])

    def test_durable_response_before_journal_update_recovers_without_another_post(self):
        case = self.first_case(); case["intentRecorded"] = True
        self.run.state["cases"][case["name"]] = case; self.run.save()
        result = self.model.request("POST", "/consent", case["payload"], self.run.tokens["ConsentManager"])
        self.run.event({"stage": "response", "case": case["name"], "response": {k: v for k, v in result.items() if k != "rawBase64"}})
        with self.silence(): self.assertTrue(self.run.run_case(case)["passed"])
        self.assertEqual(len(self.model.posts), 1)

    def test_a_gateway_503_is_not_a_successful_negative_control(self):
        case = self.first_case(); case["kind"] = "negative"
        case["expect"] = {"httpStatus": 409, "code": "policy_conflict", "unchangedPolicy": None}
        self.run.transport = Mock(); self.run.transport.request.return_value = response(503, {"detail": {"code": "service_unavailable"}})
        with self.assertRaisesRegex(module.preparation.PreparationError, "UNEXPECTED_REJECTION_STATUS"):
            self.run.run_case(case)
        with self.assertRaisesRegex(module.preparation.PreparationError, "PRESERVED_CASE_FAILURE"):
            self.run.run_case(case)
        self.assertEqual(self.run.transport.request.call_count, 1)

    def test_altered_actor_target_or_policy_evidence_fails_even_after_http_200(self):
        with self.silence(): self.run.execute()
        case = self.run.state["cases"]["grant_v1"]
        for key, wrong in (("actorOrg", "forged"), ("actorSignature", "forged"), ("targetCID", "other-object"),
                           ("policyHash", "0" * 64), ("docType", "ConsentReceipt"), ("validUntil", "")):
            with self.subTest(field=key):
                receipt = {**case["receipt"], key: wrong}
                with self.assertRaises(module.preparation.PreparationError):
                    module.validate_receipt(receipt, case, self.run.actors["RequesterA"], self.run.context)

    def test_partial_journal_is_preserved_and_blocks_new_appends(self):
        path = self.run.public / "OBSERVATIONS.jsonl"; path.write_bytes(b'{"partial":')
        with self.assertRaisesRegex(module.preparation.PreparationError, "TRUNCATED"):
            self.run.records()
        with self.assertRaisesRegex(module.preparation.PreparationError, "TRUNCATED"):
            self.run.event({"stage": "must-not-append"})
        self.assertEqual(path.read_bytes(), b'{"partial":')

    def test_public_snapshots_are_immutable_and_an_interrupted_temporary_file_is_not_adopted(self):
        (self.run.public / ".snapshot.json.tmp-interrupted").write_bytes(b'{"partial":')
        self.run.public_file("snapshot.json", b'{"complete":true}')
        self.run.public_file("snapshot.json", b'{"complete":true}')
        with self.assertRaisesRegex(module.preparation.PreparationError, "PUBLIC_EVIDENCE_CHANGED"):
            self.run.public_file("snapshot.json", b'{"changed":true}')
        self.assertEqual((self.run.public / "snapshot.json").read_bytes(), b'{"complete":true}')

    def test_public_transcript_redacts_known_secrets_but_private_bytes_remain_available(self):
        secret = self.run.tokens["RequesterA"]
        self.run.transport = Mock(); self.run.transport.request.return_value = response(500, {"detail": "unexpected " + secret})
        value = self.run.request("POST", "/access-request", "RequesterA", {})
        self.run.event({"stage": "response", "response": value})
        self.assertNotIn(secret, (self.run.public / "OBSERVATIONS.jsonl").read_text())
        self.assertIn(secret.encode(), next(self.run.private.glob("http-*.bin")).read_bytes())


class HTTPObservationTests(unittest.TestCase):
    def test_plain_text_500_keeps_status_and_exact_raw_body_hash(self):
        raw = b"upstream failed"
        error = HTTPError("http://127.0.0.1:8000", 500, "failed", {}, io.BytesIO(raw))
        with patch.object(module, "urlopen", side_effect=error): value = module.Transport().request("POST", "/access-request", {})
        self.assertEqual(value["httpStatus"], 500); self.assertFalse(value["jsonObject"])
        self.assertEqual(value["rawSHA256"], module.digest(raw))

    def test_received_status_survives_body_read_failure(self):
        received = Mock(); received.status = 200; received.read.side_effect = OSError("read failed")
        received.__enter__ = Mock(return_value=received); received.__exit__ = Mock(return_value=False)
        with patch.object(module, "urlopen", return_value=received): value = module.Transport().request("GET", "/requests/id")
        self.assertEqual(value["httpStatus"], 200); self.assertEqual(value["transportError"], "OSError")

    def test_timeout_before_headers_does_not_invent_http_status(self):
        with patch.object(module, "urlopen", side_effect=URLError("offline")):
            value = module.Transport().request("POST", "/access-request", {})
        self.assertIsNone(value["httpStatus"])

    def test_incomplete_http_body_preserves_received_status(self):
        received = Mock(); received.status = 200; received.read.side_effect = IncompleteRead(b"partial", 100)
        received.__enter__ = Mock(return_value=received); received.__exit__ = Mock(return_value=False)
        with patch.object(module, "urlopen", return_value=received): value = module.Transport().request("POST", "/consent", {})
        self.assertEqual(value["httpStatus"], 200)
        self.assertEqual(value["transportError"], "IncompleteRead")
        self.assertFalse(value["jsonObject"])

    def test_invalid_json_after_http_200_is_not_a_valid_protocol_response(self):
        received = Mock(); received.status = 200; received.read.return_value = b"not json"
        received.__enter__ = Mock(return_value=received); received.__exit__ = Mock(return_value=False)
        with patch.object(module, "urlopen", return_value=received): value = module.Transport().request("POST", "/consent", {})
        self.assertEqual(value["httpStatus"], 200)
        self.assertFalse(value["jsonObject"])
        self.assertEqual(value["rawSHA256"], module.digest(b"not json"))

    def test_unreviewed_activation_bytes_are_rejected_before_loading_private_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"; path.write_bytes(b"{}")
            with patch.object(module.activation, "validate_prepared") as validate:
                with self.assertRaisesRegex(module.preparation.PreparationError, "DIGEST_MISMATCH"):
                    module.read_context(path, "0" * 64)
                validate.assert_not_called()

    def test_a_reviewed_old_or_incomplete_activation_does_not_authorize_business_calls(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps({"schema": "EAL_V2_ACTIVATION_V1", "result": "ACTIVATED", "definition": "1.10"}))
            with patch.object(module.activation, "validate_prepared") as validate:
                with self.assertRaisesRegex(module.preparation.PreparationError, "REVIEWED_ACTIVATION_REQUIRED"):
                    module.read_context(path, module.digest(path.read_bytes()))
                validate.assert_not_called()


if __name__ == "__main__": unittest.main()
