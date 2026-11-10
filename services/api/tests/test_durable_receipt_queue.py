from concurrent.futures import ThreadPoolExecutor
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import threading
import unittest
from app.core.config import settings
from app.services import receipt_queue as queue

def exit_during_write(path):
    settings.RECEIPT_QUEUE_PATH = path
    queue.flush_queue(lambda _:os._exit(7),lambda _:None)

class DurableQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory();self.old = settings.RECEIPT_QUEUE_PATH
        settings.RECEIPT_QUEUE_PATH = str(Path(self.temp.name)/"queue.json")
    def tearDown(self):
        settings.RECEIPT_QUEUE_PATH = self.old;self.temp.cleanup()
    def receipt(self,rid="r-1"):
        return {"id":rid,"receiptType":"PublishReceipt","patientPseudoId":"p-1","eventType":"PUBLISH","bundleCID":"cid", "fileCID":"",
                "decision":"","requestOrg":"","resourceType":"Observation","purpose":"treatment","policyVersion":"0",
                "profileVersion":"profile","validationPassed":True,"txTimestamp":"2026-11-10T12:00:00Z","validFrom":None,"validUntil":None}
    def committed(self,row):
        return {**{k:v for k,v in row.items() if k != "receiptType"},"docType":row["receiptType"],"txId":"a"*64,"validFrom":"","validUntil":""}
    def test_concurrent_enqueues_survive_connection_reopen(self):
        with ThreadPoolExecutor(max_workers=12) as pool: list(pool.map(lambda i:queue.enqueue_receipt(self.receipt(str(i))),range(80)))
        self.assertEqual(len(queue.load_queue()),80);self.assertEqual({r["id"] for r in queue.load_queue()},{str(i) for i in range(80)})
    def test_duplicate_id_is_idempotent_but_changed_payload_is_rejected(self):
        row = self.receipt();queue.enqueue_receipt(row);queue.enqueue_receipt(row)
        with self.assertRaises(ValueError): queue.enqueue_receipt({**row,"bundleCID":"other"})
        self.assertEqual(len(queue.load_queue()),1)
    def test_confirmation_requires_exact_content_then_no_resubmit(self):
        row = self.receipt();queue.enqueue_receipt(row);calls = []
        self.assertEqual(queue.flush_queue(lambda r:calls.append(r),lambda _:self.committed(row))["writtenCount"],1)
        queue.flush_queue(lambda r:calls.append(r),lambda _:self.committed(row))
        self.assertEqual(len(calls),1);self.assertEqual(queue.receipt_status(row["id"])["status"],"committed")
    def test_lost_reply_queries_existing_receipt_without_rebroadcast(self):
        row = self.receipt();queue.enqueue_receipt(row);calls = []
        def lost(r): calls.append(r);raise TimeoutError("reply lost")
        queue.flush_queue(lost,lambda _:None)
        self.assertEqual(queue.receipt_status(row["id"])["status"],"unknown")
        queue.flush_queue(lost,lambda _:self.committed(row))
        self.assertEqual(len(calls),1);self.assertEqual(queue.receipt_status(row["id"])["status"],"committed")
    def test_process_exit_after_claim_never_automatically_rebroadcasts(self):
        row = self.receipt();queue.enqueue_receipt(row)
        child = multiprocessing.Process(target=exit_during_write,args=(settings.RECEIPT_QUEUE_PATH,));child.start();child.join(15)
        if child.is_alive(): child.terminate();child.join();self.fail("Test child did not exit")
        self.assertEqual(child.exitcode,7);self.assertEqual(queue.receipt_status(row["id"])["status"],"in_flight")
        calls = [];queue.flush_queue(lambda r:calls.append(r),lambda _:None)
        self.assertEqual(calls,[]);self.assertEqual(queue.receipt_status(row["id"])["status"],"unknown")
    def test_cid_substitution_cannot_confirm_commit(self):
        row = self.receipt();queue.enqueue_receipt(row)
        queue.flush_queue(lambda _:None,lambda _:{**self.committed(row),"bundleCID":"other"})
        self.assertEqual(queue.receipt_status(row["id"])["status"],"unknown")
    def test_json_migration_is_once_and_preserves_original(self):
        path = Path(settings.RECEIPT_QUEUE_PATH);raw = json.dumps([self.receipt()]);path.write_text(raw)
        self.assertEqual(len(queue.load_queue()),1)
        path.write_text(json.dumps([self.receipt("should-not-remigrate")]))
        self.assertEqual([r["id"] for r in queue.load_queue()],["r-1"])
        self.assertTrue(path.exists())
    def test_two_flushers_claim_one_pending_row_once(self):
        row = self.receipt();queue.enqueue_receipt(row);entered,release = threading.Event(),threading.Event();calls = []
        def writer(r): calls.append(r);entered.set();release.wait(5)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(queue.flush_queue,writer,lambda _:self.committed(row))
            self.assertTrue(entered.wait(5))
            second = pool.submit(queue.flush_queue,writer,lambda _:None);second.result(timeout=5)
            release.set();first.result(timeout=5)
        self.assertEqual(len(calls),1);self.assertEqual(queue.receipt_status(row["id"])["status"],"committed")
