"""Archive-reader boundary fixtures; no live/native-crypto claim is made here."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from scripts.experiments.compare_sql_reference_v2 import read_evidence


class SQLComparisonInputTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.cases={};self.intents=[];self.receipts=[];self.history=[]
        def case(name,kind,receipt=None):
            row={"kind":kind,"passed":True,"payload":{"body":"reader-boundary-fixture","signature":"NOT_A_REAL_SIGNATURE"}}
            if receipt:row["receipt"]=receipt
            self.cases[name]=row;self.intents.append({"stage":"intent","case":name,"request":copy.deepcopy(row)})
        publication={"id":"fixture-publication"};self.receipts.append(publication);case("publish","publication",publication)
        for i in range(9):
            receipt={"id":"fixture-"+str(i)};self.receipts.append(receipt);case("positive-"+str(i),"positive",receipt)
            self.history.append({"receiptId":receipt["id"],"validationStatus":"VALID","appliedToWorldState":True})
        for i in range(9):case("negative-"+str(i),"negative")
        case("replay","replay",self.receipts[1])

    def fixture(self, alter=None, stale_manifest=False, unsafe_name=False):
        registry=b'{"schema":"EAL_ACTOR_REGISTRY_V1","actors":[]}'
        capture=json.dumps({"exports":{"fixture-peer-"+str(i):self.receipts for i in range(7)}}).encode()
        prepared=b'{}';activation=json.dumps({"preparationSHA256":hashlib.sha256(prepared).hexdigest(),"registrySHA256":hashlib.sha256(registry).hexdigest()}).encode()
        summary={"result":"PASS","completedCases":20,"observedDistinctCommittedReceipts":10,"reconciledCases":0,
            "activationSHA256":hashlib.sha256(activation).hexdigest(),"cases":copy.deepcopy(self.cases)}
        audit={"schema":"EAL_V2_AUDIT_REPORT","result":"PASS","captureSHA256":hashlib.sha256(capture).hexdigest(),
            "registrySHA256":hashlib.sha256(registry).hexdigest(),"reference":{"history":copy.deepcopy(self.history)}}
        files={"actors.json":registry,"ledger-window.json":capture,"activation-report.json":activation,"preparation-report.json":prepared,
            "SUMMARY-final.json":json.dumps(summary).encode(),"OBSERVATIONS.jsonl":b''.join(json.dumps(r).encode()+b'\n' for r in self.intents)}
        original=copy.deepcopy(files)
        if alter:alter(files,audit)
        manifest_source=original if stale_manifest else files
        manifest=''.join(hashlib.sha256(v).hexdigest()+'  '+n+'\n' for n,v in manifest_source.items())
        path=self.root/'fixture.zip';report=self.root/'native.json'
        with zipfile.ZipFile(path,'w') as z:
            for name,raw in files.items():z.writestr('fixture/'+name,raw)
            z.writestr('fixture/MANIFEST-final.sha256',manifest)
            if unsafe_name:z.writestr('../outside',b'not executable')
        report.write_text(json.dumps(audit))
        return path,hashlib.sha256(path.read_bytes()).hexdigest(),report,hashlib.sha256(report.read_bytes()).hexdigest()

    def test_reader_accepts_consistent_bounded_transcript_metadata(self):
        files,summary,intents=read_evidence(*self.fixture())
        self.assertEqual(len(intents),20);self.assertEqual(len(summary["cases"]),20)

    def test_unreviewed_zip_or_audit_bytes_are_rejected(self):
        path,sha,report,pin=self.fixture()
        for args in ((path,'0'*64,report,pin),(path,sha,report,'0'*64)):
            with self.assertRaisesRegex(ValueError,'DIGEST_MISMATCH'):read_evidence(*args)

    def test_valid_outer_digest_does_not_hide_a_manifest_mismatch(self):
        def change(files,audit):files['preparation-report.json']=b'{"changed":true}'
        with self.assertRaisesRegex(ValueError,'MANIFEST_MISMATCH'):read_evidence(*self.fixture(change,stale_manifest=True))

    def test_case_receipt_cannot_differ_from_native_audited_export(self):
        def change(files,audit):
            summary=json.loads(files['SUMMARY-final.json']);summary['cases']['positive-1']['receipt']['unexpected']='substitution'
            files['SUMMARY-final.json']=json.dumps(summary).encode()
        with self.assertRaisesRegex(ValueError,'CASE_RECEIPT_DIFFERS'):read_evidence(*self.fixture(change))

    def test_native_order_and_original_request_transcript_are_required(self):
        def order(files,audit):audit['reference']['history'].reverse()
        with self.assertRaisesRegex(ValueError,'NATIVE_ORDER_DIFFERS'):read_evidence(*self.fixture(order))
        def intent(files,audit):
            rows=[json.loads(r) for r in files['OBSERVATIONS.jsonl'].splitlines()];rows[1]['request']['payload']['body']='changed'
            files['OBSERVATIONS.jsonl']=b''.join(json.dumps(r).encode()+b'\n' for r in rows)
        with self.assertRaisesRegex(ValueError,'SIGNED_INTENT_TRANSCRIPT_MISMATCH'):read_evidence(*self.fixture(intent))

    def test_incomplete_source_and_unsafe_paths_are_not_replayed(self):
        def incomplete(files,audit):
            summary=json.loads(files['SUMMARY-final.json']);summary['result']='INCOMPLETE';files['SUMMARY-final.json']=json.dumps(summary).encode()
        with self.assertRaisesRegex(ValueError,'COMPLETED_UNRECONCILED'):read_evidence(*self.fixture(incomplete))
        with self.assertRaisesRegex(ValueError,'UNSAFE_ARCHIVE_PATH'):read_evidence(*self.fixture(unsafe_name=True))


if __name__=='__main__':unittest.main()
