import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient
from app.core.config import settings
from app.main import app
from app.core.auth import authenticate_user, create_access_token, verify_access_token
from app.services import signed_requests as signed
from scripts.security.provision_identity import provision
from scripts.security.signed_client import sign, unlock

class SignedEvidenceTests(unittest.TestCase):
    def test_access_workspace_lists_only_validated_publications_in_scope(self):
        publish = {**self.publication, "txTimestamp": "2026-11-21T12:00:00Z", "fileCID": "file-cid"}
        with patch("app.routers.access.get_patient_timeline", return_value=[
            publish, {**publish, "id": "unvalidated", "validationPassed": False},
            {**publish, "id": "outside-scope", "patientPseudoId": "p-2"},
            {"id": "consent-receipt", "docType": "ConsentReceipt", "eventType": "CONSENT_CREATE"},
        ]) as timeline, patch("app.routers.access.get_active_consent_policy", return_value=None):
            result = self.client.get("/access/workspace/p-1", headers=self.headers())
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json()["policyStatus"], "missing")
            self.assertEqual(result.json()["publications"], [{
                "id": "pub-1", "resourceType": "Observation", "publishedAt": publish["txTimestamp"],
                "parts": ["file", "bundle"],
            }])
            self.assertEqual(self.client.get("/access/workspace/other", headers=self.headers()).status_code, 403)
            timeline.assert_called_once_with("p-1")

    def test_missing_consent_endorsement_does_not_leave_an_unknown_receipt(self):
        envelope = self.envelope()
        with patch("app.clients.fabric.read_receipt", side_effect=RuntimeError("receipt does not exist")), \
             patch("app.clients.fabric.fabric_client.invoke", side_effect=RuntimeError(
                 "endorsement failure during invoke: consent policy for patient p-1 does not exist")):
            response = self.client.post("/access-request", headers=self.headers(), json=envelope.model_dump())
            self.assertEqual(response.status_code, 409)
            self.assertEqual(response.json()["detail"]["code"], "consent_required")
            self.assertIs(response.json()["detail"]["requestSent"], False)

    def test_controlled_delivery_requires_exact_current_grant_and_rechecks_before_release(self):
        envelope = self.envelope()
        _, _, grant_id, receipt = self.matching(envelope)
        policy = json.loads(receipt["policySnapshotJSON"])
        path = "/access/receipts/" + grant_id + "/content"
        with (
            patch.object(settings, "EAL_CONTROLLED_CONTENT_ENABLED", False),
            patch("app.routers.access.cat_cid", new_callable=AsyncMock) as cat,
        ):
            self.assertEqual(self.client.get(path, headers=self.headers()).status_code, 404)
            cat.assert_not_called()
        with (
            patch.object(settings, "EAL_CONTROLLED_CONTENT_ENABLED", True),
            patch("app.routers.access.read_receipt", return_value=receipt) as find_grant,
            patch("app.clients.fabric.read_receipt", return_value=self.publication),
            patch("app.routers.access.get_active_consent_policy", return_value=policy) as current,
            patch("app.routers.access.cat_cid", new_callable=AsyncMock, return_value=b'{"resourceType":"Bundle"}') as cat,
        ):
            self.assertEqual(self.client.get(path).status_code, 401)
            self.assertEqual(self.client.get(path, headers=self.headers("operator")).status_code, 403)
            self.assertEqual(self.client.get(path, headers=self.headers("clinician")).status_code, 403)
            find_grant.return_value = dict(receipt, targetCID="another-file-cid")
            self.assertEqual(self.client.get(path, headers=self.headers()).status_code, 403)
            find_grant.return_value = dict(receipt, decision="DENIED")
            self.assertEqual(self.client.get(path, headers=self.headers()).status_code, 403)
            find_grant.return_value = receipt
            current.return_value = dict(policy, version=2)
            self.assertEqual(self.client.get(path, headers=self.headers()).status_code, 403)
            class Later(datetime):
                @classmethod
                def now(cls, tz=None):
                    return datetime.now(timezone.utc) + timedelta(minutes=10)
            with patch("app.services.signed_requests.datetime", Later):
                self.assertEqual(self.client.get(path, headers=self.headers()).status_code, 403)
            cat.assert_not_called()

            current.return_value = policy
            ok = self.client.get(path, headers=self.headers())
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(ok.headers["cache-control"], "private, no-store")
            self.assertIn("attachment", ok.headers["content-disposition"])
            self.assertEqual(ok.content, b'{"resourceType":"Bundle"}')
            cat.assert_awaited_once_with("bound-cid", max_bytes=10 * 1024 * 1024)
            current.side_effect = [policy, dict(policy, enabled=False, version=2)]
            race = self.client.get(path, headers=self.headers())
            self.assertEqual(race.status_code, 403)
            self.assertNotIn("resourceType", race.text)
            self.assertEqual(self.client.get("/view-cid/bound-cid", headers=self.headers("operator")).status_code, 404)

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory();root = Path(cls.temp.name);cls.root = root
        repo = root/"repo";(repo/"services/fabric/chaincode/receipts-go").mkdir(parents=True)
        roster = [{"actorId":name,"username":name,"role":role,"organization":"org-A","patients":["p-1"]}
                  for name,role in [("manager","ConsentManager"),("requester","Requester"),("auditor","Auditor"),("clinician","Clinician"),("operator","Admin")]]
        provision(repo,roster,root/"private",root/"identity")
        cls.credentials = {r["username"]:r for r in json.loads((root/"private/credentials.json").read_text())}
        cls.saved = (settings.EAL_AUTH_SECRET,settings.EAL_AUTH_USERS_PATH,settings.EAL_ACTOR_REGISTRY_PATH)
        settings.EAL_AUTH_SECRET = "isolated-identity-regression-secret-"*2
        settings.EAL_AUTH_USERS_PATH = str(root/"identity/users.json");settings.EAL_ACTOR_REGISTRY_PATH = str(root/"identity/actors.json")
        cls.users = {name:authenticate_user(name,row["password"]) for name,row in cls.credentials.items()}
        cls.tokens = {name:create_access_token(user) for name,user in cls.users.items()}
        cls.keys = {name:unlock(json.loads(Path(row["keyFile"]).read_text()),row["password"]) for name,row in cls.credentials.items()}
        cls.publication = {"id":"pub-1","docType":"PublishReceipt","eventType":"PUBLISH","validationPassed":True,
                           "patientPseudoId":"p-1","resourceType":"Observation","bundleCID":"bound-cid"}
        cls.publication_patch = patch("app.routers.consent.read_receipt",return_value=cls.publication);cls.publication_patch.start()
        cls.pin = patch("app.services.atomic_consent._gateway_certificate_hash",return_value="a"*64);cls.pin.start()
        cls.client = TestClient(app)
    @classmethod
    def tearDownClass(cls):
        settings.EAL_AUTH_SECRET,settings.EAL_AUTH_USERS_PATH,settings.EAL_ACTOR_REGISTRY_PATH = cls.saved
        cls.pin.stop();cls.publication_patch.stop();cls.temp.cleanup()
    def headers(self,name="requester"): return {"Authorization":"Bearer "+self.tokens[name]}
    def envelope(self,name="requester",operation="ACCESS_EVALUATE",patient="p-1",parameters=None):
        parameters = parameters or {"publishReceiptId":"pub-1","targetPart":"bundle","purpose":"treatment"}
        return signed.SignedEnvelope(**sign(self.keys[name],name,operation,patient,parameters,settings.PROFILE_VERSION))
    def matching(self,envelope):
        request,actor,rid = signed.verify_envelope(envelope,self.users["requester"],"ACCESS_EVALUATE")
        policy = {"docType":"consentPolicy","patientPseudoId":"p-1","allowedOrgs":["org-A"],"resourceTypes":["Observation"],
                  "purpose":"treatment","enabled":True,"validFrom":"","validUntil":"","version":1,"updatedAt":request["issuedAt"]}
        snapshot = json.dumps(policy,separators=(",",":"))
        receipt = {"id":rid,"evidenceVersion":"EAL_EVIDENCE_V2","signedRequestJSON":envelope.body,"actorSignature":envelope.signature,
                   "actorId":actor["actorId"],"actorOrg":actor["organization"],"actorRole":actor["role"],
                   "actorKeySHA256":hashlib.sha256(signed.b64decode(actor["publicKeySPKI"])).hexdigest(),"registrySHA256":signed.load_registry()[1],
                   "requestId":request["requestId"],"patientPseudoId":"p-1","profileVersion":settings.PROFILE_VERSION,
                   "issuerMSPID":settings.FABRIC_MSP_ID,"issuerCertificateSHA256":"a"*64,"issuerId":"gateway","txId":"b"*64,
                   "txTimestamp":request["issuedAt"],"docType":"AccessReceipt","eventType":"ACCESS_GRANTED","decision":"GRANTED","reason":"Allowed by policy",
                   "evaluationMethod":"EvaluatePublishedAccessV2","validationPassed":True,"requestOrg":"org-A","resourceType":"Observation","purpose":"treatment",
                   "policyVersion":"1","validFrom":"","validUntil":"","publishReceiptId":"pub-1","targetCID":"bound-cid",
                   "policySnapshotJSON":snapshot,"policyHash":hashlib.sha256(b"EAL_CONSENT_POLICY_V1\n"+snapshot.encode()).hexdigest()}
        return request,actor,rid,receipt

    def test_login_uses_server_enrollment_not_requested_role(self):
        r = self.client.post("/auth/login",json={"username":"requester","password":self.credentials["requester"]["password"],"role":"Admin"})
        self.assertEqual(r.status_code,200);self.assertEqual(r.json()["user"]["role"],"Requester")
        self.assertEqual(r.json()["user"]["organization"],"org-A");self.assertNotIn("passwordHash",r.text)
        self.assertIsNone(authenticate_user("requester","wrong"));self.assertIsNone(authenticate_user("admin1","demo123"))
    def test_token_tamper_and_disabled_enrollment(self):
        self.assertIsNone(verify_access_token(self.tokens["requester"]+"x"))
        path = Path(settings.EAL_AUTH_USERS_PATH);original = path.read_bytes()
        try:
            value = json.loads(original);value["users"][1]["enabled"] = False;path.write_text(json.dumps(value))
            self.assertIsNone(verify_access_token(self.tokens["requester"]))
        finally: path.write_bytes(original)
    def test_unconfigured_identity_fails_closed(self):
        with patch.object(settings,"EAL_AUTH_SECRET",""):
            self.assertEqual(self.client.post("/auth/login",json={"username":"requester","password":"x"}).status_code,503)
        self.assertEqual(self.client.get("/unconfigured-sensitive-route").status_code,403)
    def test_unsigned_input_missing_bearer_and_wrong_roles(self):
        self.assertEqual(self.client.post("/access-request",json={}).status_code,401)
        self.assertEqual(self.client.post("/access-request",json={},headers=self.headers("auditor")).status_code,403)
        self.assertEqual(self.client.post("/access-request",json={"patientPseudoId":"p-1","requestOrg":"org-A"},headers=self.headers()).status_code,422)
    def test_signature_actor_scope_and_injected_parameters(self):
        cases = []
        changed = self.envelope().model_dump();changed["body"] = changed["body"].replace("treatment","research");cases.append((changed,403))
        cases.append((self.envelope("manager").model_dump(),403));cases.append((self.envelope(patient="other").model_dump(),403))
        cases.append((self.envelope(parameters={"publishReceiptId":"pub-1","targetPart":"bundle","purpose":"treatment","requestOrg":"org-B"}).model_dump(),400))
        with patch("app.routers.consent.submit_signed") as submit:
            for value,status in cases:
                self.assertEqual(self.client.post("/access-request",headers=self.headers(),json=value).status_code,status)
            submit.assert_not_called()
    def test_duplicate_json_rejected(self):
        envelope = self.envelope();envelope.body = '{"schema":"other",'+envelope.body[1:]
        with self.assertRaises(ValueError): signed.verify_envelope(envelope,self.users["requester"],"ACCESS_EVALUATE")
    def test_route_forwards_the_verified_exact_intent(self):
        e = self.envelope();request,actor,rid,receipt = self.matching(e)
        with patch("app.routers.consent.submit_signed",return_value=receipt) as submit:
            r = self.client.post("/access-request",headers=self.headers(),json=e.model_dump())
            self.assertEqual(r.status_code,200);self.assertEqual(r.json()["receiptId"],rid)
            self.assertEqual(submit.call_args.args[1:],(request,actor,rid))
    def test_lost_reply_reconciles_without_second_broadcast(self):
        e = self.envelope();request,actor,rid,receipt = self.matching(e)
        with patch("app.clients.fabric.read_receipt",side_effect=[RuntimeError("does not exist"),receipt,self.publication]), \
             patch("app.clients.fabric.fabric_client.invoke",side_effect=TimeoutError("reply lost")) as invoke:
            self.assertEqual(signed.submit_signed(e,request,actor,rid),receipt);self.assertEqual(invoke.call_count,1)
    def test_unavailable_before_submission_never_broadcasts(self):
        e = self.envelope();request,actor,rid,_ = self.matching(e)
        with patch("app.clients.fabric.read_receipt",side_effect=RuntimeError("unavailable")),patch("app.clients.fabric.fabric_client.invoke") as invoke:
            with self.assertRaises(signed.SignedServiceUnavailable): signed.submit_signed(e,request,actor,rid)
            invoke.assert_not_called()
    def test_wrong_existing_receipt_never_broadcasts(self):
        e = self.envelope();request,actor,rid,receipt = self.matching(e);receipt["actorOrg"] = "forged"
        with patch("app.clients.fabric.read_receipt",return_value=receipt),patch("app.clients.fabric.fabric_client.invoke") as invoke:
            with self.assertRaises(ValueError): signed.submit_signed(e,request,actor,rid)
            invoke.assert_not_called()
    def test_receipt_target_decision_policy_and_actor_tampering(self):
        e = self.envelope();request,actor,rid,receipt = self.matching(e)
        with patch("app.clients.fabric.read_receipt",return_value=self.publication):
            self.assertTrue(signed.receipt_matches(receipt,e,request,actor,rid))
            for field,value in {"targetCID":"wrong","requestOrg":"org-B","resourceType":"DocumentReference","policyHash":"0"*64,
                                "registrySHA256":"0"*64,"decision":"DENIED","reason":"wrong","issuerCertificateSHA256":"0"*64}.items():
                with self.subTest(field=field):
                    changed = copy.deepcopy(receipt);changed[field] = value
                    self.assertFalse(signed.receipt_matches(changed,e,request,actor,rid))
    def test_unknown_outcome_preserves_reference(self):
        e = self.envelope();rid = self.matching(e)[2]
        with patch("app.routers.consent.submit_signed",side_effect=signed.SignedOutcomeUnknown(rid)):
            r = self.client.post("/access-request",headers=self.headers(),json=e.model_dump())
            self.assertEqual(r.status_code,503);self.assertEqual(r.json()["detail"]["receiptId"],rid)
    def test_receipt_status_owner_and_publication_scope(self):
        with patch("app.routers.consent.read_receipt",return_value={"actorId":"manager"}):
            self.assertEqual(self.client.get("/requests/id",headers=self.headers()).status_code,403)
        self.assertEqual(self.client.get("/publications/other",headers=self.headers()).status_code,403)
        with patch("app.routers.access.get_patient_timeline",return_value=[self.publication,{"docType":"AccessReceipt","id":"not-a-publication"}]):
            self.assertEqual([r["id"] for r in self.client.get("/publications/p-1",headers=self.headers()).json()["publications"]],["pub-1"])
    def test_integrity_uses_receipt_cid_and_auditor_scope(self):
        with patch("app.routers.verify.read_receipt",return_value=self.publication),patch("app.routers.verify.verify_cid",new_callable=AsyncMock,return_value={"integrityVerified":True}) as verify:
            r = self.client.get("/verify-receipt/pub-1?targetPart=bundle&cid=forged",headers=self.headers("auditor"))
            self.assertEqual(r.status_code,200);verify.assert_awaited_once_with("bound-cid")
        self.assertEqual(self.client.get("/audit/other",headers=self.headers("auditor")).status_code,403)
        self.assertEqual(self.client.get("/view-cid/anything",headers=self.headers("auditor")).status_code,403)
    def test_signed_consent_manager_route(self):
        params = {"allowedOrgs":["org-A"],"resourceTypes":["Observation"],"purpose":"treatment","enabled":True,"validFrom":"","validUntil":"","expectedVersion":0}
        e = self.envelope("manager","CONSENT_UPSERT",parameters=params)
        with patch("app.routers.consent.submit_signed",return_value={"patientPseudoId":"p-1","decision":"CREATED","policyVersion":"1"}) as submit:
            r = self.client.post("/consent",headers=self.headers("manager"),json=e.model_dump())
            self.assertEqual(r.status_code,200);self.assertEqual(submit.call_args.args[2]["actorId"],"manager")
    def document_data(self):
        return {"patientPseudoId":"p-1","organizationId":"org-A","purpose":"treatment","documentTypeCode":"34108-1",
                "documentTypeSystem":"http://loinc.org","documentTypeDisplay":"Outpatient Note","documentDate":"2026-11-10T12:00:00Z","submitToFhir":"true"}
    def test_document_validation_rejection_has_no_add_or_fhir_submission(self):
        with patch("app.routers.documents.compute_cid_for_bytes",new_callable=AsyncMock,return_value="validated-cid"), \
             patch("app.routers.documents.validate_bundle",new_callable=AsyncMock,return_value={"issue":[{"severity":"error"}]}), \
             patch("app.routers.documents.add_file_bytes",new_callable=AsyncMock) as add, \
             patch("app.routers.documents.submit_transaction_bundle",new_callable=AsyncMock) as fhir,patch("app.routers.documents.write_file_anchor") as receipt:
            r = self.client.post("/publish-document",headers=self.headers("clinician"),data=self.document_data(),files={"file":("note.pdf",b"%PDF-1.7\nexample","application/pdf")})
            self.assertEqual(r.status_code,400);add.assert_not_awaited();fhir.assert_not_awaited();receipt.assert_not_called()
    def test_document_cid_change_stops_before_fhir_or_ledger(self):
        with patch("app.routers.documents.compute_cid_for_bytes",new_callable=AsyncMock,return_value="validated-cid"), \
             patch("app.routers.documents.validate_bundle",new_callable=AsyncMock,return_value={"issue":[]}), \
             patch("app.routers.documents.add_file_bytes",new_callable=AsyncMock,return_value={"Hash":"other"}), \
             patch("app.routers.documents.submit_transaction_bundle",new_callable=AsyncMock) as fhir,patch("app.routers.documents.write_file_anchor") as receipt:
            r = self.client.post("/publish-document",headers=self.headers("clinician"),data=self.document_data(),files={"file":("note.pdf",b"%PDF-1.7\nexample","application/pdf")})
            self.assertEqual(r.status_code,502);fhir.assert_not_awaited();receipt.assert_not_called()
    def test_publication_scope_is_checked_before_hash_or_storage(self):
        with patch("app.routers.documents.compute_cid_for_bytes",new_callable=AsyncMock) as compute:
            for change in ({"patientPseudoId":"other"},{"organizationId":"org-B"}):
                r = self.client.post("/publish-document",headers=self.headers("clinician"),data={**self.document_data(),**change},files={"file":("note.pdf",b"%PDF-1.7\nexample","application/pdf")})
                self.assertEqual(r.status_code,403)
            compute.assert_not_awaited()

    def test_backend_diagnostics_reject_unscoped_and_unsigned_work(self):
        with patch("app.routers.benchmark.asyncio.create_subprocess_exec",new_callable=AsyncMock) as process:
            for value,status in [({"workflow":"consent","patientPseudoId":"p-1"},400),({"workflow":"publish","patientPseudoId":"other"},403),({"workflow":"audit","patientPseudoId":"p-1","scenario":"timeline_plus_cid"},400)]:
                r = self.client.post("/benchmark/run",headers=self.headers("operator"),json=value)
                self.assertEqual(r.status_code,status)
            process.assert_not_awaited()

    def test_webcrypto_utf8_signature_interoperates_with_python(self):
        from datetime import datetime,timezone
        vector = json.loads((Path(__file__).resolve().parents[2]/"fabric/chaincode/receipts-go/testdata/webcrypto_request.json").read_text())
        request = json.loads(vector["body"])
        actor = {"actorId":request["actorId"],"role":"Requester","enabled":True,"organization":"org-A","patients":[request["patientPseudoId"]],"publicKeySPKI":vector["publicKeySPKI"]}
        class FrozenTime(datetime):
            @classmethod
            def now(cls,tz=None): return datetime(2026,11,10,12,1,tzinfo=timezone.utc)
        with patch.object(signed,"datetime",FrozenTime),patch.object(signed,"load_registry",return_value=({actor["actorId"]:actor},"0"*64)):
            decoded,_,_ = signed.verify_envelope(signed.SignedEnvelope(body=vector["body"],signature=vector["signature"]),{"actorId":actor["actorId"],"role":"Requester"},"ACCESS_EVALUATE")
            self.assertEqual(decoded["patientPseudoId"],"p-interop-é")

    def test_async_acknowledgement_is_pending_without_fabric_write(self):
        payload = {"patientPseudoId":"p-1","organizationId":"org-A","purpose":"treatment","observationCode":"29463-7","observationSystem":"http://loinc.org","observationDisplay":"Body weight","effectiveDateTime":"2026-11-10T12:00:00Z","valueQuantity":{"value":70,"unit":"kg","code":"kg"},"submitToFhir":False}
        with patch("app.routers.publish_async.validate_bundle",new_callable=AsyncMock,return_value={"issue":[]}),patch("app.routers.publish_async.add_json",new_callable=AsyncMock,return_value={"Hash":"cid"}),patch("app.routers.publish_async.enqueue_receipt",return_value={"status":"pending"}),patch("app.routers.publish_async.create_receipt") as writer:
            response = self.client.post("/publish-event-async",json=payload,headers=self.headers("clinician"))
            self.assertEqual(response.status_code,200);self.assertEqual(response.json()["status"],"pending");writer.assert_not_called()
