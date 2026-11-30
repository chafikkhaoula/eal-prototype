"""Import-path and recovery boundaries; fixtures are not live ledger evidence."""
from contextlib import redirect_stdout
import base64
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
            (app_root / "app/clients").mkdir(parents=True)
            (app_root / "app/core").mkdir()
            for folder in ("app", "app/clients", "app/core"):
                (app_root / folder / "__init__.py").write_text("")
            (app_root / "app/clients/fabric.py").write_text(
                "import os,subprocess\nassert hasattr(subprocess,'check_output')\n"
                "class Client:\n def _peer_env(self,peer_address,peer_tls_cert):\n"
                "  return dict(os.environ,CORE_PEER_ADDRESS=peer_address)\nfabric_client=Client()\n")
            (app_root / "app/core/config.py").write_text(
                "from types import SimpleNamespace\nsettings=SimpleNamespace(FABRIC_CRYPTO_BASE='/fixture',"
                "FABRIC_CHANNEL='mychannel',FABRIC_CHAINCODE='receipts')\n")
            binary = root / "peer"
            binary.write_text("#!" + sys.executable + "\n" + r'''
import json,os,sys
from pathlib import Path
args=sys.argv[1:]
assert args[:2]==['chaincode','query']
ctor=json.loads(args[args.index('-c')+1])['Args']
with open(os.environ['FIXTURE_QUERY_LOG'],'a') as log: log.write(json.dumps(args)+'\n')
if ctor[0]=='GetBlockByNumber':
    payload=b'\x0a\x00\xff\x80'+bytes([int(ctor[2])])+b'\x0a'
else:
    assert ctor==['GetPatientTimeline','synthetic']
    payload=b'[{"id":"explicitly-synthetic-fixture"}]'
if '--hex' in args:
    prefix=b'hex:' if os.environ.get('FIXTURE_BAD_HEX') else b''
    sys.stdout.buffer.write(prefix+payload.hex().encode()+b'\n')
elif '--raw' in args and os.environ.get('FIXTURE_RAW_MODE')=='legacy':
    # Faithful to Fabric v2.5.4 fmt.Println([]byte), not JSON or protobuf.
    print('['+' '.join(str(value) for value in payload)+']')
else:
    sys.stdout.buffer.write(payload+b'\n')
''')
            binary.chmod(0o755)
            script = Path(module.__file__).with_name("capture_evidence_window.py")
            raw = script.read_bytes(); sha = module.digest(raw)
            log = root / "query.log"
            env = {"PATH": str(root), "FIXTURE_QUERY_LOG": str(log), "FIXTURE_RAW_MODE": "legacy"}
            args = ["--inside-container", "--first", "10", "--last", "11", "--patient", "synthetic"]
            broken = subprocess.run([sys.executable, str(script), *args], cwd=root, env=env, capture_output=True)
            self.assertNotEqual(broken.returncode, 0)
            self.assertIn(b"No module named 'app'", broken.stderr)
            old_bootstrap = "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));p=sys.argv[1];sys.argv=sys.argv[1:];runpy.run_path(p,run_name='__main__')"
            legacy = subprocess.run([sys.executable, "-c", old_bootstrap, str(app_root), str(script), *args], cwd=root, env=env, capture_output=True)
            self.assertNotEqual(legacy.returncode, 0)
            self.assertIn(b"JSONDecodeError", legacy.stderr)
            self.assertIn(b"line 1 column 5", legacy.stderr)
            command = [sys.executable, "-c", module.BOOTSTRAP, str(script), sha, str(app_root), "10", "11", "synthetic"]
            for raw_mode in ("legacy", "modern"):
                log.write_text("")
                fixed = subprocess.run(command, cwd=root, env={**env, "FIXTURE_RAW_MODE": raw_mode}, capture_output=True, check=True)
                packet = json.loads(fixed.stdout)
                value = packet["capture"]
                module.validate_wire(value, packet["wireObservations"], 10, 11, "synthetic")
                self.assertEqual(len(value["peerBlocks"]), 7)
                self.assertEqual(len(packet["wireObservations"]), 21)
                for block in value["blocks"]:
                    decoded = base64.b64decode(block["protobufBase64"])
                    self.assertEqual(decoded, b"\x0a\x00\xff\x80" + bytes([block["number"]]) + b"\x0a")
                calls = [json.loads(line) for line in log.read_text().splitlines()]
                self.assertEqual(len(calls), 21)
                self.assertTrue(all(call[:2] == ["chaincode", "query"] and call[-1] == "--hex" and "--raw" not in call for call in calls))
            self.assertEqual(script.read_bytes(), raw)
            invalid = subprocess.run(command, cwd=root, env={**env, "FIXTURE_BAD_HEX": "1"}, capture_output=True)
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn(b"NONCANONICAL_HEX_QUERY_OUTPUT", invalid.stderr)
            self.assertNotIn(b'EAL_HEX_CAPTURE_RECOVERY_V1', invalid.stdout)
            before = log.read_bytes()
            command[4] = "0" * 64
            changed = subprocess.run(command, cwd=root, env=env, capture_output=True)
            self.assertNotEqual(changed.returncode, 0)
            self.assertIn(b"FROZEN_CAPTURE_HELPER_CHANGED", changed.stderr)
            self.assertEqual(log.read_bytes(), before)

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
        def collect_packet(step, args, **kwargs):
            _, row = original_call("capture-seven-peers", args, **kwargs).split("\n", 1)
            value = json.loads(row)
            for blocks in [value["blocks"], *value["peerBlocks"].values()]:
                for block in blocks:
                    block["protobufBase64"] = base64.b64encode(bytes([block["number"], 0, 255, 10])).decode()
            wire = []
            for name, port, _ in module.acceptance.preparation.PEERS:
                queries = [("qscc", ["GetBlockByNumber", "mychannel", str(block["number"])], base64.b64decode(block["protobufBase64"])) for block in value["peerBlocks"][name]]
                queries.append(("receipts", ["GetPatientTimeline", run.patient], json.dumps(value["exports"][name]).encode()))
                for chaincode, arguments, payload in queries:
                    stdout = payload.hex().encode() + b"\n"
                    wire.append({"peer": name, "peerAddress": f"{name}:{port}", "chaincode": chaincode, "arguments": arguments,
                        "encoding": "peer-query-hex", "stdoutBase64": base64.b64encode(stdout).decode(), "stdoutSHA256": module.digest(stdout),
                        "stderrSHA256": module.digest(b""), "payloadSHA256": module.digest(payload), "payloadBytes": len(payload)})
            return "CAPTURED_PEER=fixture\n" + json.dumps({"schema": "EAL_HEX_CAPTURE_RECOVERY_V1", "capture": value, "wireObservations": wire})
        run.calls.run.side_effect = collect_packet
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
        self.assertEqual(args[0], "capture-seven-peers-with-hex")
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
            value["capture"]["exports"][next(iter(value["capture"]["exports"]))] = []
            return progress + "\n" + json.dumps(value)
        run.calls.run.side_effect = wrong
        with patch.object(module, "validate_live", return_value={}):
            with self.assertRaisesRegex(module.acceptance.preparation.PreparationError, "DISAGREEMENT"):
                module.collect(run, engine=Mock())
        self.assertFalse((run.public / "ledger-window.json").exists())
        record = json.loads(next(run.public.glob("CAPTURE-RECOVERY-fixture*.json")).read_text())
        self.assertEqual(record["result"], "INCOMPLETE")
        self.assertEqual(len(fixture.model.posts), 20)

    def test_missing_duplicate_or_changed_wire_evidence_is_rejected(self):
        _, run = self.make_run()
        packet = json.loads(run.calls.run.side_effect("fixture", []).split("\n", 1)[1])
        value, original = packet["capture"], packet["wireObservations"]
        changes = [original[:-1], original + [original[0]]]
        changed = copy.deepcopy(original); changed[0]["payloadSHA256"] = "0" * 64; changes.append(changed)
        changed = copy.deepcopy(original); changed[0]["stdoutBase64"] = base64.b64encode(b"[10 0 255]\n").decode(); changes.append(changed)
        changed_value = copy.deepcopy(value); changed_value["peerBlocks"][original[0]["peer"]][0]["protobufBase64"] = base64.b64encode(b"different").decode()
        for wire in changes:
            with self.assertRaises(module.acceptance.preparation.PreparationError):
                module.validate_wire(value, wire, 10, 19, run.patient)
        with self.assertRaisesRegex(module.acceptance.preparation.PreparationError, "NATIVE_BLOCK_WIRE_BYTES_DIFFER"):
            module.validate_wire(changed_value, original, 10, 19, run.patient)


if __name__ == "__main__": unittest.main()
