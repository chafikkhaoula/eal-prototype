"""Isolated SQLite/security controls; these are not live Fabric experiments."""
import base64
import copy
from concurrent.futures import ThreadPoolExecutor
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from scripts.experiments.sql_reference_v2 import SQLReference, Rejected, projection, policy_json, timestamp, utc_stamp


def crash_worker(path, registry, profile, now, envelope, before_commit):
    class Crashing(SQLReference):
        def _after_policy_write(self, con):
            if before_commit: os._exit(73)
    db = Crashing(path, registry, profile, lambda: now)
    db.submit(envelope, "manager", "CONSENT_UPSERT")
    os._exit(74)


class SQLReferenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name);self.path = self.root / "reference.sqlite"
        self.time = "2026-11-14T21:18:00.123456789Z";self.profile = "fixture-profile"
        self.keys, actors = {}, []
        for name, role, org, enabled in [("manager","ConsentManager","org-A",True), ("requester","Requester","org-A",True),
            ("other","Requester","org-B",True), ("clinician","Clinician","org-A",True), ("disabled","Requester","org-A",False)]:
            key = ec.generate_private_key(ec.SECP256R1());self.keys[name] = key
            raw = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            actors.append({"actorId":name,"organization":org,"role":role,"publicKeySPKI":base64.urlsafe_b64encode(raw).decode().rstrip("="),"patients":["p-1"],"enabled":enabled})
        self.registry = json.dumps({"schema":"EAL_ACTOR_REGISTRY_V1","actors":actors}).encode()
        self.db = SQLReference.create(self.path,self.registry,self.profile,lambda:self.time)
        self.publication = {"docType":"PublishReceipt","id":"pub-1","patientPseudoId":"p-1","eventType":"PUBLISH",
            "validationPassed":True,"bundleCID":"fixture-cid","resourceType":"Observation","profileVersion":self.profile,"policyVersion":"0","txTimestamp":self.time}
        self.db.seed_publication(self.publication)

    def policy(self, version=0, **extra):
        return {"allowedOrgs":["org-A"],"resourceTypes":["Observation"],"purpose":"treatment","enabled":True,
            "validFrom":"2026-11-14T20:00:00Z","validUntil":"2026-11-15T21:00:00Z","expectedVersion":version,**extra}

    def sign(self, op, p, actor="manager", **extra):
        request = {"schema":"EAL_SIGNED_REQUEST_V1","actorId":actor,"operation":op,"requestId":str(uuid.uuid4()),
            "issuedAt":"2026-11-14T21:16:00Z","expiresAt":"2026-11-14T21:20:00Z","patientPseudoId":"p-1",
            "profileVersion":self.profile,"parameters":p,**extra}
        return self.sign_body(json.dumps(request,separators=(",",":")),actor)

    def sign_body(self, body, actor="manager"):
        r,s = utils.decode_dss_signature(self.keys[actor].sign(b"EAL_SIGNED_REQUEST_V1\n"+body.encode(),ec.ECDSA(hashes.SHA256())))
        return {"body":body,"signature":base64.urlsafe_b64encode(r.to_bytes(32,"big")+s.to_bytes(32,"big")).decode().rstrip("=")}

    def create(self, **parameters):
        return self.db.submit(self.sign("CONSENT_UPSERT",self.policy(**parameters)),"manager","CONSENT_UPSERT")

    def access(self, purpose="treatment", actor="requester", **extra):
        p={"publishReceiptId":"pub-1","targetPart":"bundle","purpose":purpose,**extra}
        return self.db.submit(self.sign("ACCESS_EVALUATE",p,actor),actor,"ACCESS_EVALUATE")

    def test_full_lifecycle_preserves_history_targets_signatures_and_sql_provenance(self):
        created=self.create();self.assertEqual(created["decision"],"CREATED")
        self.assertEqual(self.access()["decision"],"GRANTED")
        self.assertEqual(self.access(actor="other")["reason"],"Requesting organization not allowed")
        self.assertEqual(self.access("emergency")["reason"],"Purpose not allowed")
        updated=self.create(version=1,purpose="emergency")
        self.assertEqual(updated["previousPolicyHash"],created["policyHash"])
        self.assertEqual(self.access("emergency")["decision"],"GRANTED")
        self.assertEqual(self.access()["reason"],"Purpose not allowed")
        revoked=self.db.submit(self.sign("CONSENT_REVOKE",{"expectedVersion":2}),"manager","CONSENT_REVOKE")
        self.assertEqual(revoked["previousPolicyHash"],updated["policyHash"])
        self.assertEqual(self.access("emergency")["reason"],"Policy disabled")
        reopened=SQLReference(self.path,self.registry,self.profile,lambda:self.time)
        state=reopened.export()
        self.assertEqual(len(state["receipts"]),10);self.assertEqual(state["consumedNonces"],9)
        self.assertEqual([r["version"] for r in state["policyHistory"]],[1,2,3])
        self.assertFalse(state["currentPolicies"][0]["enabled"])
        self.assertEqual(state["journalMode"],"wal");self.assertEqual(state["synchronous"],2)
        for r in state["receipts"]:
            self.assertEqual(r["storageBackend"],"EAL_SQL_REFERENCE_V1")
            self.assertTrue(r["sqlCommitId"].startswith("sql-"))
            self.assertNotIn("txId",r);self.assertNotIn("issuerMSPID",r)
        access=next(r for r in state["receipts"] if r["eventType"]=="ACCESS_GRANTED")
        self.assertEqual(access["targetCID"],"fixture-cid");self.assertEqual(access["publishReceiptId"],"pub-1")

    def test_replay_returns_same_record_and_nonce_changes_do_not_overwrite_evidence(self):
        envelope=self.sign("CONSENT_UPSERT",self.policy())
        first=self.db.submit(envelope,"manager","CONSENT_UPSERT")
        self.assertEqual(first,self.db.submit(envelope,"manager","CONSENT_UPSERT"))
        request=json.loads(envelope["body"]);request["parameters"]["purpose"]="other"
        before=self.db.export()
        with self.assertRaises(Rejected):self.db.submit(self.sign_body(json.dumps(request)),"manager","CONSENT_UPSERT")
        self.assertEqual(before,self.db.export())

    def test_concurrent_identical_nonce_has_one_committed_result(self):
        envelope=self.sign("CONSENT_UPSERT",self.policy());barrier=threading.Barrier(8)
        def attempt(_):
            barrier.wait(timeout=10)
            return self.db.submit(envelope,"manager","CONSENT_UPSERT")
        with ThreadPoolExecutor(max_workers=8) as executor:results=list(executor.map(attempt,range(8)))
        self.assertTrue(all(r==results[0] for r in results))
        state=self.db.export();self.assertEqual(len(state["receipts"]),2);self.assertEqual(state["consumedNonces"],1)

    def test_competing_expected_versions_do_not_lose_an_update(self):
        self.create();barrier=threading.Barrier(2)
        envelopes=[self.sign("CONSENT_UPSERT",self.policy(1,purpose=p)) for p in ("emergency","research")]
        def attempt(envelope):
            barrier.wait(timeout=10)
            try:return self.db.submit(envelope,"manager","CONSENT_UPSERT")["decision"]
            except Rejected as e:return e.status
        with ThreadPoolExecutor(max_workers=2) as executor:results=list(executor.map(attempt,envelopes))
        self.assertCountEqual(results,["UPDATED",409]);self.assertEqual(len(self.db.export()["policyHistory"]),2)

    def test_stale_mutation_does_not_consume_nonce_or_change_policy(self):
        self.create();before=self.db.export()
        with self.assertRaises(Rejected) as caught:self.create(version=0)
        self.assertEqual(caught.exception.status,409);self.assertEqual(before,self.db.export())

    def test_failure_between_policy_and_history_writes_rolls_everything_back(self):
        envelope=self.sign("CONSENT_UPSERT",self.policy());before=self.db.export()
        def fail(con):raise RuntimeError("controlled failure after staged policy write")
        self.db._after_policy_write=fail
        with self.assertRaisesRegex(RuntimeError,"controlled failure"):self.db.submit(envelope,"manager","CONSENT_UPSERT")
        self.assertEqual(before,self.db.export())

    def test_other_connections_cannot_observe_partial_policy_and_receipt_writes(self):
        entered,release=threading.Event(),threading.Event()
        def pause(con):entered.set();self.assertTrue(release.wait(timeout=10))
        self.db._after_policy_write=pause;before=self.db.export();envelope=self.sign("CONSENT_UPSERT",self.policy())
        with ThreadPoolExecutor(max_workers=1) as executor:
            pending=executor.submit(self.db.submit,envelope,"manager","CONSENT_UPSERT")
            try:self.assertTrue(entered.wait(timeout=10));self.assertEqual(before,self.db.export())
            finally:release.set()
            pending.result(timeout=10)
        self.assertEqual(len(self.db.export()["policyHistory"]),1)

    def test_process_exit_before_commit_has_no_partial_mutation(self):
        envelope=self.sign("CONSENT_UPSERT",self.policy());before=self.db.export()
        process=multiprocessing.get_context("spawn").Process(target=crash_worker,args=(self.path,self.registry,self.profile,self.time,envelope,True))
        process.start();process.join(timeout=15)
        if process.is_alive():process.kill();process.join();self.fail("Controlled child did not exit")
        self.assertEqual(process.exitcode,73);self.assertEqual(before,self.db.export())

    def test_process_exit_after_commit_can_be_reconciled_without_second_write(self):
        envelope=self.sign("CONSENT_UPSERT",self.policy())
        process=multiprocessing.get_context("spawn").Process(target=crash_worker,args=(self.path,self.registry,self.profile,self.time,envelope,False))
        process.start();process.join(timeout=15)
        if process.is_alive():process.kill();process.join();self.fail("Controlled child did not exit")
        self.assertEqual(process.exitcode,74)
        before=self.db.export();saved=next(r for r in before["receipts"] if r["eventType"]=="CONSENT_CREATE")
        self.assertEqual(saved,self.db.receipt(saved["id"]))
        self.assertEqual(saved,self.db.submit(envelope,"manager","CONSENT_UPSERT"))
        self.assertEqual(before,self.db.export())

    def test_tampered_signature_session_role_patient_unknown_and_disabled_actors(self):
        p={"publishReceiptId":"pub-1","targetPart":"bundle","purpose":"treatment"}
        before=self.db.export()
        valid=self.sign("ACCESS_EVALUATE",p,"requester")
        tampered={**valid,"body":valid["body"].replace('"treatment"','"emergency"')}
        cases=[(tampered,"requester","ACCESS_EVALUATE"),(valid,"other","ACCESS_EVALUATE"),
            (self.sign("CONSENT_UPSERT",self.policy(),"clinician"),"clinician","CONSENT_UPSERT"),
            (self.sign("ACCESS_EVALUATE",p,"requester",patientPseudoId="p-other"),"requester","ACCESS_EVALUATE"),
            (self.sign("ACCESS_EVALUATE",p,"disabled"),"disabled","ACCESS_EVALUATE"),
            (self.sign("ACCESS_EVALUATE",p,"requester",actorId="unknown"),"unknown","ACCESS_EVALUATE")]
        for envelope,actor,op in cases:
            with self.subTest(actor=actor):
                with self.assertRaises(Rejected) as caught:self.db.submit(envelope,actor,op)
                self.assertEqual(caught.exception.status,403)
                self.assertEqual(before,self.db.export())

    def test_signed_operation_is_bound_to_trusted_route(self):
        envelope=self.sign("CONSENT_UPSERT",self.policy())
        with self.assertRaises(Rejected):self.db.submit(envelope,"manager","ACCESS_EVALUATE")
        self.assertEqual(self.db.export()["consumedNonces"],0)

    def test_target_part_other_patient_and_wrong_receipt_type_are_rejected(self):
        created=self.create();before=self.db.export()
        for extra in ({"targetPart":"file"},{"publishReceiptId":created["id"]},{"requestingInstitution":"org-A"}):
            with self.subTest(extra=extra):
                with self.assertRaises(Rejected) as caught:self.access(**extra)
                self.assertEqual(caught.exception.status,400)
        with self.assertRaises(Rejected) as caught:self.access(publishReceiptId="missing")
        self.assertEqual(caught.exception.status,404);self.assertEqual(before,self.db.export())

    def test_time_validity_and_nanosecond_boundaries(self):
        self.assertEqual(utc_stamp("2026-11-14T22:18:00.123456789+01:00"),self.time)
        self.assertEqual(timestamp(self.time)-timestamp("2026-11-14T21:18:00.123456788Z"),1)
        for issued,expires in [("2026-11-14T21:18:00.123456790Z","2026-11-14T21:20:00Z"),
            ("2026-11-14T21:16:00Z","2026-11-14T21:18:00.123456788Z"),
            ("2026-11-14T21:00:00Z","2026-11-14T21:20:00Z")]:
            with self.subTest(issued=issued):
                with self.assertRaises(Rejected):self.db.submit(self.sign("CONSENT_UPSERT",self.policy(),issuedAt=issued,expiresAt=expires),"manager","CONSENT_UPSERT")

    def test_policy_time_resource_and_revocation_predicates(self):
        self.create(validFrom="2026-11-14T21:18:00.123456790Z")
        self.assertEqual(self.access()["reason"],"Policy not yet active")
        self.create(version=1,validUntil="2026-11-14T21:18:00.123456788Z")
        self.assertEqual(self.access()["reason"],"Policy expired")
        self.create(version=2,resourceTypes=["DocumentReference"])
        self.assertEqual(self.access()["reason"],"Resource type not allowed")
        self.db.submit(self.sign("CONSENT_REVOKE",{"expectedVersion":3}),"manager","CONSENT_REVOKE")
        self.assertEqual(self.access()["reason"],"Policy disabled")

    def test_duplicate_members_unknown_parameters_and_wrong_types_are_rejected(self):
        good=self.sign("CONSENT_UPSERT",self.policy())
        duplicate=good["body"].replace('"expectedVersion":0','"expectedVersion":0,"expectedVersion":1')
        envelopes=[self.sign_body(duplicate), self.sign("CONSENT_UPSERT",self.policy(expectedVersion=True)),
            self.sign("CONSENT_UPSERT",self.policy(enabled="true")),self.sign("CONSENT_UPSERT",self.policy(allowedOrgs=[])),
            self.sign("CONSENT_UPSERT",self.policy(allowedOrgs=[" "])),self.sign("CONSENT_UPSERT",self.policy(extra="unknown")),
            self.sign("CONSENT_UPSERT",self.policy(validUntil="2026-11-13T21:00:00Z"))]
        before=self.db.export()
        for envelope in envelopes:
            with self.subTest(body=envelope["body"]):
                with self.assertRaises(Rejected):self.db.submit(envelope,"manager","CONSENT_UPSERT")
                self.assertEqual(before,self.db.export())

    def test_publication_is_a_trusted_seed_and_cannot_seed_an_access_decision(self):
        with self.assertRaises(Rejected):self.db.seed_publication({**self.publication,"docType":"AccessReceipt","eventType":"ACCESS_GRANTED"})
        with self.assertRaises(Rejected):self.db.seed_publication(self.publication)
        self.assertEqual(len(self.db.export()["receipts"]),1)

    def test_history_and_nonce_rows_are_not_updated_or_deleted_by_application_sql(self):
        self.create()
        for table in ("receipts","policy_history","nonces","metadata"):
            with self.subTest(table=table):
                with self.db.connect() as con:
                    with self.assertRaises(sqlite3.IntegrityError):con.execute("DELETE FROM "+table)
        self.assertEqual(len(self.db.export()["policyHistory"]),1)

    def test_database_cannot_be_reopened_with_another_registry_or_profile(self):
        changed=json.loads(self.registry);changed["actors"][0]["organization"]="other-org"
        with self.assertRaises(Rejected):SQLReference(self.path,json.dumps(changed).encode(),self.profile,lambda:self.time)
        with self.assertRaises(Rejected):SQLReference(self.path,self.registry,"other-profile",lambda:self.time)
        with self.assertRaises(FileExistsError):SQLReference.create(self.path,self.registry,self.profile,lambda:self.time)

    def test_backup_retains_committed_state_and_is_exclusive(self):
        self.create();backup=self.root/"snapshot.sqlite";self.db.backup(backup)
        reopened=SQLReference(backup,self.registry,self.profile,lambda:self.time)
        self.assertEqual(self.db.export(),reopened.export())
        with self.assertRaises(FileExistsError):self.db.backup(backup)

    def test_policy_json_matches_go_struct_order_and_html_unicode_escaping(self):
        p={"docType":"consentPolicy","patientPseudoId":"p<>&\u2028\u2029","allowedOrgs":["org-A"],"resourceTypes":["Observation"],
            "purpose":"treatment","enabled":True,"validFrom":"","validUntil":"","version":1,"updatedAt":self.time}
        text=policy_json(p)
        self.assertIn('p\\u003c\\u003e\\u0026\\u2028\\u2029',text)
        self.assertEqual(list(json.loads(text)),list(p))


if __name__ == "__main__":unittest.main()
