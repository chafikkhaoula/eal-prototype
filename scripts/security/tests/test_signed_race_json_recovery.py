"""Synthetic controls for a narrowly reviewed before-broadcast recovery."""
import base64
import copy
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts.security import recover_signed_races_json_v2 as module
from scripts.security.tests import test_signed_races_v2 as fixtures


def packet(expected, txids):
    rows = list(expected.values())
    encoded = base64.b64encode(json.dumps(rows).encode().hex().encode() + b"\n").decode()
    row = {"heightBefore": 58299, "heightAfter": 58299, "receipts": rows, "timelineHexStdoutBase64": encoded,
        "transactions": {tx: {"returnCode": 1, "classification": "NOT_FOUND_QUERY", "stdoutBase64": "",
            "stderr": "Failed to get transaction with id " + tx + ": not found"} for tx in txids}}
    return {"peers": {name: copy.deepcopy(row) for name, _, _ in module.races.preparation.PEERS}}


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.SignedSchedulingTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.old_run = self.fixture.run
        native = self.old_run.native
        def stop_before_send(action, candidates=None, actor=None):
            if action == "submit": raise module.races.preparation.PreparationError("simulated receipt differs")
            return native(action, candidates, actor)
        self.old_run.native = stop_before_send
        with redirect_stdout(io.StringIO()), self.assertRaises(module.races.preparation.PreparationError):
            self.old_run.trial(0, "access_first", 1)
        self.original = copy.deepcopy(self.old_run.state["trials"][module.FIRST])
        self.run = run = module.RecoveredRace.__new__(module.RecoveredRace)
        run.__dict__.update(self.old_run.__dict__)
        run.private = self.old_run.private.parent / "recovery-private"
        run.public = self.old_run.public.parent / "recovery-public"
        run.private.mkdir(mode=0o700); run.public.mkdir(mode=0o700)
        run.path = run.private / "journal.json"
        run.native = native
        run.state = copy.deepcopy(self.old_run.state)
        run.state["trials"] = {}
        self.txids = [c["txId"] for c in self.original["candidates"].values()]
        self.expected = {**run.baseline_receipts, self.original["httpCases"]["setup"]["receipt"]["id"]: self.original["httpCases"]["setup"]["receipt"]}

    def test_seven_read_only_queries_must_confirm_exact_setup_and_no_candidates(self):
        module.validate_read_only(packet(self.expected, self.txids), self.expected, self.txids)
        variants = []
        p = packet(self.expected, self.txids); p["peers"].pop(next(iter(p["peers"]))); variants.append(p)
        for field in ("heightBefore", "heightAfter"):
            p = packet(self.expected, self.txids); next(iter(p["peers"].values()))[field] += 1; variants.append(p)
        p = packet(self.expected, self.txids); next(iter(p["peers"].values()))["transactions"][self.txids[0]]["classification"] = "FOUND"; variants.append(p)
        p = packet(self.expected, self.txids); next(iter(p["peers"].values()))["transactions"][self.txids[0]]["stderr"] = "connection refused"; variants.append(p)
        p = packet(self.expected, self.txids); next(iter(p["peers"].values()))["receipts"] = []; variants.append(p)
        for value in variants:
            with self.assertRaises(module.races.preparation.PreparationError): module.validate_read_only(value, self.expected, self.txids)

    def test_corrupt_timeline_wire_cannot_be_accepted_as_the_export(self):
        value = packet(self.expected, self.txids)
        next(iter(value["peers"].values()))["timelineHexStdoutBase64"] = base64.b64encode(b"5b5d\n").decode()
        with self.assertRaisesRegex(module.races.preparation.PreparationError, "WIRE_BYTES"):
            module.validate_read_only(value, self.expected, self.txids)

    def test_recovery_keeps_committed_setup_but_cannot_reuse_an_old_candidate(self):
        self.run.state["trials"][module.FIRST] = module.recovered_trial(self.original)
        retired = [c["simulatedReceipt"]["id"] for c in self.original["candidates"].values()]
        self.run.state["recovery"] = {"retiredReceiptIds": retired}
        posts_before = len(self.fixture.model.posts)
        with redirect_stdout(io.StringIO()):
            for i, (order, repeat) in enumerate(module.races.PLAN): self.run.trial(i, order, repeat)
        self.assertEqual(len(self.fixture.model.posts) - posts_before, 59)
        self.assertEqual(len(self.fixture.native.submissions), 60)
        self.assertEqual(self.fixture.model.policy["version"], 63)
        self.assertTrue(all(t.get("complete") for t in self.run.state["trials"].values()))
        self.assertEqual(self.run.state["trials"][module.FIRST]["httpCases"]["setup"], self.original["httpCases"]["setup"])
        new_ids = {c["simulatedReceipt"]["id"] for t in self.run.state["trials"].values() for c in t["candidates"].values()}
        self.assertFalse(new_ids & set(retired))
        self.assertEqual(self.old_run.state["trials"][module.FIRST], self.original)

    def test_projection_recovery_never_modifies_the_original_trial_object(self):
        value = module.recovered_trial(self.original)
        self.assertEqual(set(value["httpCases"]), {"setup"})
        self.assertEqual(value["candidates"], {})
        self.assertEqual(value["broadcastIntents"], {})
        value["httpCases"]["setup"]["receipt"]["decision"] = "changed"
        self.assertEqual(self.original["httpCases"]["setup"]["receipt"]["decision"], "UPDATED")

    def test_the_known_failure_log_is_required_before_any_live_recovery_query(self):
        root = Path(self.fixture.run.private).parent / "private-clients"
        self.run.client_private = root
        old = root / ("signed-races-v2-" + self.run.activation_sha[:12])
        (old / "logs").mkdir(parents=True)
        journal = {"runnerSHA256": module.OLD_RUNNER_SHA, "clientSHA256": module.OLD_CLIENT_SHA,
            "activationSHA256": self.run.activation_sha, "planSHA256": module.races.PLAN_SHA256, "trials": {module.FIRST: self.original}}
        (old / "journal.json").write_bytes(module.json_bytes(journal))
        (old / "logs" / "fixture-native-submit.log").write_text("connection refused\n")
        summary = {"activationSHA256": self.run.activation_sha, "trials": {module.FIRST: self.original}}
        self.run.calls = Mock()
        with patch.object(module, "review_archive", return_value=(summary, [], b"fixture")), self.assertRaisesRegex(module.races.preparation.PreparationError, "EXACT_LOCAL_PRE_BROADCAST"):
            module.prepare_recovery(self.run, Path("fixture.zip"), module.FAILED_ARCHIVE_SHA)
        self.run.calls.run.assert_not_called()
        self.assertEqual(self.run.state["trials"], {})

    def test_only_the_reviewed_failure_archive_digest_can_be_used(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "unknown.zip"; path.write_bytes(b"not the reviewed evidence")
            with self.assertRaisesRegex(module.races.preparation.PreparationError, "DIGEST_REQUIRED"):
                module.review_archive(path, module.FAILED_ARCHIVE_SHA)

    def test_bounded_protobuf_decoder_rejects_truncation_and_invalid_tags(self):
        for raw in (b"\x80", b"\x00", b"\x0a\x04x", b"\x0b", b"\xff" * 12):
            with self.subTest(raw=raw), self.assertRaises(module.races.preparation.PreparationError): module.protobuf_fields(raw)


if __name__ == "__main__": unittest.main()
