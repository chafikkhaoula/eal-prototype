"""Import-path and recovery boundaries; fixtures are not live ledger evidence."""
from contextlib import redirect_stdout
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts.security import resume_signed_capture_v2 as module
from scripts.security.tests import test_accept_signed_workflows_v2 as client_tests


class CaptureImportRecoveryTests(unittest.TestCase):
    def test_frozen_file_runs_with_the_image_app_root_and_unchanged_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); app_root = root / "image"
            (app_root / "app").mkdir(parents=True)
            (app_root / "app/__init__.py").write_text("SENTINEL='image-app'\n")
            script = root / "mounted/scripts/security/capture.py"; script.parent.mkdir(parents=True)
            script.write_text("from app import SENTINEL\nimport json,sys\nprint(json.dumps({'app':SENTINEL,'args':sys.argv[1:]}))\n")
            raw = script.read_bytes(); sha = module.digest(raw)
            env = {"PATH": str(Path(sys.executable).parent)}
            broken = subprocess.run([sys.executable, str(script)], cwd=root, env=env, capture_output=True)
            self.assertNotEqual(broken.returncode, 0)
            self.assertIn(b"No module named 'app'", broken.stderr)
            command = [sys.executable, "-c", module.BOOTSTRAP, str(script), sha, str(app_root), "10", "12", "synthetic"]
            fixed = subprocess.run(command, cwd=root, env=env, capture_output=True, check=True)
            value = json.loads(fixed.stdout)
            self.assertEqual(value["app"], "image-app")
            self.assertEqual(value["args"], ["--inside-container", "--first", "10", "--last", "12", "--patient", "synthetic"])
            self.assertEqual(script.read_bytes(), raw)
            command[4] = "0" * 64
            changed = subprocess.run(command, cwd=root, env=env, capture_output=True)
            self.assertNotEqual(changed.returncode, 0)
            self.assertIn(b"FROZEN_CAPTURE_HELPER_CHANGED", changed.stderr)
            self.assertNotIn(b"image-app", changed.stdout)

    def make_run(self):
        fixture = client_tests.AcceptanceBoundaryTests("test_full_client_matrix_has_twenty_posts_ten_receipts_and_no_fabric_audit_claim")
        fixture.setUp(); self.addCleanup(fixture.doCleanups)
        with redirect_stdout(io.StringIO()): fixture.run.execute()
        run = fixture.run
        run.public.joinpath("ledger-window.json").unlink()
        run.calls.directory = run.private / "logs"; run.calls.directory.mkdir()
        old = run.calls.directory / "1-0001-capture-seven-peers.log"
        old.write_text("ModuleNotFoundError: No module named 'app'\n")
        run.prepared = {"source": {"files": [{"path": "scripts/security/capture_evidence_window.py", "sha256": "d" * 64}]}}
        run.records = lambda: []
        original_call = run.calls.run.side_effect
        run.calls.run.side_effect = lambda step, args, **kwargs: original_call("capture-seven-peers", args, **kwargs)
        run.calls.run.reset_mock()
        return fixture, run

    def test_collection_and_original_resume_send_no_additional_business_posts(self):
        fixture, run = self.make_run()
        state_before = copy.deepcopy(run.state)
        old_log = next(run.calls.directory.glob("*.log")).read_bytes()
        with patch.object(module, "validate_live", return_value={}), redirect_stdout(io.StringIO()):
            module.collect(run, engine=Mock())
            run.execute()
        self.assertEqual(len(fixture.model.posts), 20)
        self.assertEqual(len(fixture.model.receipts), 10)
        self.assertEqual(run.state["cases"], state_before["cases"])
        self.assertEqual(next(run.calls.directory.glob("*.log")).read_bytes(), old_log)
        receipt = json.loads(next(run.public.glob("CAPTURE-RECOVERY-fixture*.json")).read_text())
        self.assertEqual(receipt["result"], "COLLECTED")
        self.assertEqual(receipt["newBusinessHTTPPosts"], 0)
        self.assertEqual(receipt["nativeVerifier"], "PENDING_INDEPENDENT_RAW_ARCHIVE_REVIEW")
        self.assertEqual(run.calls.run.call_count, 1)
        args = run.calls.run.call_args.args
        self.assertEqual(args[0], "capture-seven-peers-with-app-root")
        self.assertEqual(args[1][:6], ["docker", "exec", "eal-api", "python", "-c", module.BOOTSTRAP])

    def test_partial_matrix_cannot_enter_capture_recovery(self):
        _, run = self.make_run()
        run.state["cases"]["consent_revoke"]["passed"] = False
        with self.assertRaisesRegex(module.acceptance.preparation.PreparationError, "TWENTY_CASES"):
            module.collect(run, engine=Mock())
        run.calls.run.assert_not_called()

    def test_disagreeing_export_is_preserved_as_failure_and_not_published_as_window(self):
        fixture, run = self.make_run()
        original = run.calls.run.side_effect
        def wrong(step, args, **kwargs):
            raw = original("capture-seven-peers", args, **kwargs)
            progress, row = raw.split("\n", 1); value = json.loads(row)
            value["exports"][next(iter(value["exports"]))] = []
            return progress + "\n" + json.dumps(value)
        run.calls.run.side_effect = wrong
        with patch.object(module, "validate_live", return_value={}):
            with self.assertRaisesRegex(module.acceptance.preparation.PreparationError, "DISAGREEMENT"):
                module.collect(run, engine=Mock())
        self.assertFalse((run.public / "ledger-window.json").exists())
        record = json.loads(next(run.public.glob("CAPTURE-RECOVERY-fixture*.json")).read_text())
        self.assertEqual(record["result"], "INCOMPLETE")
        self.assertEqual(len(fixture.model.posts), 20)


if __name__ == "__main__": unittest.main()
