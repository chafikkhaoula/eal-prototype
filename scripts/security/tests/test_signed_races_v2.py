"""Synthetic scheduling/client recovery controls. No live Fabric trial runs here."""
import copy
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from scripts.security import run_signed_races_v2 as module
from scripts.security.tests import test_accept_signed_workflows_v2 as fixtures


class SchedulingModel:
    """Independent split simulate/commit model with policy-version validation."""
    def __init__(self, run, model):
        self.run, self.model = run, model
        self.prepared, self.statuses, self.submissions = {}, {}, []
        self.block = 100
        self.lose_ack_once = False
        self.reverse_concurrent = False

    def __call__(self, action, candidates=None, actor=None):
        if action == "prepare":
            body = json.loads(actor["body"])
            clone = fixtures.ModelTransport(self.model.actors, self.model.patient, self.model.profile, self.model.context)
            clone.policy, clone.receipts = copy.deepcopy(self.model.policy), copy.deepcopy(self.model.receipts)
            route = "/access-request" if body["operation"] == "ACCESS_EVALUATE" else "/consent/revoke"
            result = clone.request("POST", route, actor, self.run.tokens[body["actorId"]])
            if result["httpStatus"] != 200: raise AssertionError(result)
            receipt = result["body"]["receipt"]
            value = {"schema": "EAL_SIGNED_RACE_CANDIDATE_V1", "txId": receipt["txId"], "simulatedReceipt": receipt,
                "policyRead": {"key": "consent:" + self.run.patient, "block": self.model.policy["version"], "transactionIndex": 0},
                "endorsers": ["FIXTURE-ORG1", "FIXTURE-ORG2", "FIXTURE-ORG3"], "envelopeBase64": "FIXTURE_NOT_A_NATIVE_ENVELOPE"}
            self.prepared[value["txId"]] = copy.deepcopy(value)
            return value
        if action == "status":
            tx = candidates[0]["txId"]
            return self.statuses.get(tx, {"txId": tx, "observed": False, "queryStatus": 500})
        if action == "check": return {"identity": "PASS", "candidates": len(candidates or [])}
        if action not in ("submit", "submit-pair"): raise AssertionError(action)
        # Both candidates for this trial must have been simulated first.
        prepared_roles = {v["simulatedReceipt"]["docType"] for v in self.prepared.values()
            if v["policyRead"]["block"] == self.model.policy["version"]}
        if len(candidates) == 2 and prepared_roles != {"ConsentReceipt", "AccessReceipt"}: raise AssertionError("not both prepared")
        selected = list(candidates)
        if action == "submit-pair" and self.reverse_concurrent: selected.reverse()
        self.reverse_concurrent = not self.reverse_concurrent
        for value in selected:
            tx, receipt = value["txId"], value["simulatedReceipt"]
            if tx in self.submissions: raise AssertionError("candidate was rebroadcast")
            self.submissions.append(tx); self.block += 1
            expected = int(receipt["policyVersion"]) - (receipt["docType"] == "ConsentReceipt")
            valid = self.model.policy["version"] == expected
            if valid:
                self.model.receipts[receipt["id"]] = copy.deepcopy(receipt)
                if receipt["docType"] == "ConsentReceipt": self.model.policy = json.loads(receipt["policySnapshotJSON"])
            self.statuses[tx] = {"txId": tx, "observed": True, "block": self.block, "transactionIndex": 0,
                "validationCode": 0 if valid else 11, "validationName": "VALID" if valid else "MVCC_READ_CONFLICT"}
        if self.lose_ack_once:
            self.lose_ack_once = False
            raise module.preparation.PreparationError("FIXTURE_LOST_REPLY_AFTER_BROADCAST")
        return [{"txId": v["txId"], "broadcastStatus": "SUCCESS"} for v in candidates]


class SignedSchedulingTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.AcceptanceBoundaryTests()
        fixture.setUp()
        self.addCleanup(fixture.temporary.cleanup)
        with redirect_stdout(io.StringIO()): fixture.run.execute()
        original = fixture.run
        self.run = run = module.Race.__new__(module.Race)
        run.__dict__.update(original.__dict__)
        run.baseline_receipts = original.expected_receipts()
        run.publication = next(r for r in run.baseline_receipts.values() if r["docType"] == "PublishReceipt")
        run.original_policy = max((r for r in run.baseline_receipts.values() if r["docType"] == "ConsentReceipt"), key=lambda r: int(r["policyVersion"]))
        run.state = {"schema": module.SCHEMA, "trials": {}, "firstBlock": 10, "lastBlock": 19,
            "runnerSHA256": "a" * 64, "clientSHA256": "b" * 64}
        run.binary_sha = "b" * 64
        self.model = original.transport
        run.native = self.native = SchedulingModel(run, self.model)
        run.capture = lambda: run.state.update(captured=True)
        # The model's public baseline files belong to this test only.
        for p in run.public.glob("*"): p.unlink()

    def silence(self): return redirect_stdout(io.StringIO())
    def execute(self):
        with self.silence():
            for i, (order, repeat) in enumerate(module.PLAN): self.run.trial(i, order, repeat)

    def test_thirty_stateful_trials_use_original_patient_and_sixty_candidate_broadcasts(self):
        initial_posts = len(self.model.posts)
        self.execute()
        self.assertEqual(len(self.native.submissions), 60)
        self.assertEqual(len(self.model.posts) - initial_posts, 60)
        self.assertEqual(len(self.run.state["trials"]), 30)
        self.assertEqual(self.model.policy["version"], 63)
        self.assertIs(self.model.policy["enabled"], False)
        for t in self.run.state["trials"].values():
            self.assertTrue(t["complete"])
            self.assertEqual(t["httpCases"]["post_revoke"]["receipt"]["decision"], "DENIED")
            self.assertEqual(t["candidates"]["access"]["policyRead"], t["candidates"]["revoke"]["policyRead"])
            for c in t["candidateCases"].values(): self.assertEqual(json.loads(c["payload"]["body"])["patientPseudoId"], self.run.patient)
        statuses = [t["statuses"]["access"]["validationName"] for t in self.run.state["trials"].values()]
        self.assertEqual(statuses[:10], ["VALID"] * 10)
        self.assertEqual(statuses[10:20], ["MVCC_READ_CONFLICT"] * 10)
        self.assertEqual(set(statuses[20:]), {"VALID", "MVCC_READ_CONFLICT"})

    def test_completed_trials_are_not_resubmitted_on_resume(self):
        self.execute(); before = (len(self.native.submissions), len(self.model.posts))
        self.execute()
        self.assertEqual((len(self.native.submissions), len(self.model.posts)), before)

    def test_lost_broadcast_reply_is_read_only_reconciled_without_resubmission(self):
        self.native.lose_ack_once = True
        with self.silence(), self.assertRaisesRegex(module.preparation.PreparationError, "LOST_REPLY"):
            self.run.trial(0, "access_first", 1)
        self.assertEqual(len(self.native.submissions), 1)
        with self.silence(): self.run.trial(0, "access_first", 1)
        self.assertEqual(len(self.native.submissions), 2)
        self.assertTrue(self.run.state["trials"]["01-access_first-01"]["complete"])

    def test_intent_without_observed_transaction_is_never_broadcast_again(self):
        real = self.run.native
        def fail(action, candidates=None, actor=None):
            if action == "submit": raise module.preparation.PreparationError("FIXTURE_INTERRUPTED_BEFORE_SEND")
            return real(action, candidates, actor)
        self.run.native = fail
        with self.silence(), self.assertRaises(module.preparation.PreparationError): self.run.trial(0, "access_first", 1)
        self.run.native = real
        with self.silence(), patch.object(module.time, "monotonic", side_effect=[0, 101]), self.assertRaisesRegex(module.preparation.PreparationError, "NO_AUTOMATIC_REBROADCAST"):
            self.run.trial(0, "access_first", 1)
        self.assertEqual(self.native.submissions, [])

    def test_setup_commit_with_lost_http_reply_is_not_posted_twice(self):
        real = self.model.request; lost = [False]
        def request(method, route, payload=None, token=None):
            result = real(method, route, payload, token)
            if route == "/consent" and method == "POST" and not lost[0]:
                lost[0] = True
                raise module.preparation.PreparationError("FIXTURE_INTERRUPTED_AFTER_HTTP_COMMIT")
            return result
        self.model.request = request
        initial = len(self.model.posts)
        with self.silence(), self.assertRaises(module.preparation.PreparationError): self.run.trial(0, "access_first", 1)
        with self.silence(): self.run.trial(0, "access_first", 1)
        self.assertEqual(len(self.model.posts) - initial, 2)
        self.assertTrue(self.run.state["trials"]["01-access_first-01"]["httpCases"]["setup"]["reconciled"])

    def test_race_cannot_be_summarized_as_complete_before_raw_capture(self):
        with self.silence(): self.run.trial(0, "access_first", 1); result = self.run.finish("FIXTURE_INCOMPLETE")
        self.assertEqual(result, 1)
        summary = json.loads(next(self.run.public.glob("SUMMARY-*.json")).read_text())
        self.assertEqual(summary["result"], "INCOMPLETE")
        self.assertEqual(summary["nativeVerifier"], "PENDING_SEPARATE_RAW_ARCHIVE_REVIEW")

    def test_validity_follows_ledger_order_and_not_submission_or_reply_order(self):
        valid = {"observed": True, "block": 1, "transactionIndex": 0, "validationCode": 0, "validationName": "VALID"}
        later = {**valid, "transactionIndex": 1}
        stale = {**later, "validationCode": 11, "validationName": "MVCC_READ_CONFLICT"}
        module.validate_order("access_first", valid, later)
        module.validate_order("revoke_first", stale, valid)
        module.validate_order("concurrent_submit", stale, valid)
        for order, a, r in (("access_first", stale, valid), ("revoke_first", valid, later), ("concurrent_submit", later, valid),
                             ("concurrent_submit", {**stale, "validationCode": 10}, valid), ("access_first", valid, valid)):
            with self.subTest(order=order, access=a, revoke=r), self.assertRaises(module.preparation.PreparationError): module.validate_order(order, a, r)

    def test_unjournaled_policy_change_prevents_the_next_trial(self):
        self.model.policy = {**self.model.policy, "version": 100}
        with self.assertRaisesRegex(module.preparation.PreparationError, "EXPECTED_PREVIOUS"):
            self.run.trial(0, "access_first", 1)
        self.assertEqual(self.native.submissions, [])

    def test_candidate_policy_version_tampering_stops_before_broadcast(self):
        real = self.run.native
        def alter(action, candidates=None, actor=None):
            result = real(action, candidates, actor)
            if action == "prepare" and result["simulatedReceipt"]["docType"] == "ConsentReceipt": result["policyRead"]["block"] += 1
            return result
        self.run.native = alter
        with self.assertRaisesRegex(module.preparation.PreparationError, "SAME_ACTIVE_POLICY"):
            self.run.trial(0, "access_first", 1)
        self.assertEqual(self.native.submissions, [])


if __name__ == "__main__": unittest.main()
