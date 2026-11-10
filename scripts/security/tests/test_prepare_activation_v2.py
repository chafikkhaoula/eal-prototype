"""Boundaries that must hold before any real network activation is attempted."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.security import prepare_activation_v2 as prepare
from scripts.security.provision_identity import provision


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo, self.private = self.root / "repo", self.root / "private"
        chaincode = self.repo / prepare.CHAINCODE
        chaincode.mkdir(parents=True)
        (chaincode / "gateway_identity_policy.go").write_text('package main\nconst gatewayMSPID = "Org1MSP"\nconst gatewayCertificateSHA256 = "' + "a" * 64 + '"\n')
        self.identity = self.repo / "services/api/data/identity"
        row = {"actorId": "manager", "username": "manager", "role": "ConsentManager", "organization": "org-A", "patients": ["fresh-patient"]}
        self.enrollment = provision(self.repo, [row], self.private, self.identity)
        (self.repo / ".gitignore").write_text("services/api/data/identity/\n")
        (self.repo / "reviewed.py").write_text("print('reviewed')\n")
        for command in (["init", "-q"], ["add", "."], ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "Fixture"]):
            subprocess.run(["git", "-C", str(self.repo), *command], check=True, capture_output=True)
        self.head = subprocess.check_output(["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True).strip()
        self.output = self.root / "public-report.json"
        self.bin, self.config = self.root / "bin", self.root / "config"
        self.bin.mkdir(); self.config.mkdir()
        (self.bin / "peer").write_bytes(b"public peer executable fixture")
        (self.config / "core.yaml").write_text("public: configuration\n")
        self.definition = {"sequence": 10, "version": "1.10", "endorsement_plugin": "escc", "validation_plugin": "vscc",
            "validation_parameter": "EiAvQ2hhbm5lbC9BcHBsaWNhdGlvbi9FbmRvcnNlbWVudA==", "collections": {},
            "approvals": {msp: True for msp in prepare.MSPS}}
        self.probe = {"gatewayMSP": "Org1MSP", "gatewayCertificateSHA256": "a" * 64,
            "settings": {"FABRIC_CHANNEL": "mychannel", "FABRIC_CHAINCODE": "receipts", "FABRIC_CFG_PATH": "/fabric/config"},
            "peerBinarySHA256": prepare.digest((self.bin / "peer").read_bytes()),
            "definitions": {peer[0]: copy.deepcopy(self.definition) for peer in prepare.PEERS}}
        self.commands = []
        self.fail_step = None

    def tearDown(self):
        self.temp.cleanup()

    def container(self, name):
        return {"Name": "/" + name, "Id": "id-" + name, "Image": "sha256:" + "b" * 64,
            "Config": {"Env": ["PASSWORD=DO-NOT-EXPORT-THIS", "EAL_AUTH_SECRET=DO-NOT-EXPORT-THIS"],
                       "Labels": {"com.docker.compose.project": "fabric", "com.docker.compose.service": name}},
            "HostConfig": {"PortBindings": {}}, "State": {"Status": "running", "OOMKilled": False,
                "Health": {"Log": [{"Output": "DO-NOT-EXPORT-THIS"}]}},
            "NetworkSettings": {"Networks": {"fabric_test": {"Aliases": [name], "IPAddress": "172.19.0.2"}}},
            "Mounts": [{"Type": "bind", "Source": str(source), "Destination": dest, "RW": False}
                       for source, dest in ((self.bin, "/fabric/bin"), (self.config, "/fabric/config"))]}

    def runner(self, logs):
        real = prepare.Commands(logs)
        outer = self
        class Fake:
            def run(self, step, command, **kwargs):
                outer.commands.append((step, command, kwargs))
                if step == outer.fail_step:
                    raise prepare.PreparationError("COMMAND_FAILED:" + step)
                if command[0] == "git":
                    return real.run(step, command, **kwargs)
                if step == "inspect-existing":
                    return json.dumps([outer.container(name) for name in command[2:]])
                if step == "query-seven-peers":
                    return json.dumps(outer.probe)
                if step == "go-version":
                    return "go version go1.24.4 linux/amd64"
                if step == "package-chaincode":
                    if command[0] == "docker":
                        value = next(part for part in command if part.startswith("type=bind,source=") and part.endswith(",target=/out"))
                        outer.package = Path(value.removeprefix("type=bind,source=").removesuffix(",target=/out")) / "receipts-1.11.tar.gz"
                    else:
                        outer.package = Path(command[4])
                    outer.package.write_bytes(b"packaged reviewed source fixture")
                    return ""
                if step == "calculate-package-id":
                    return "receipts_1.11_" + outer.enrollment["registrySHA256"][:12] + ":" + prepare.digest(outer.package.read_bytes())
                if step.startswith("image-id-"):
                    return "sha256:" + "c" * 64
                if step == "api-image-tests":
                    return "Ran 59 tests in 2.000s\n\nOK"
                return ""
        return Fake()

    def run_prepare(self):
        with patch.object(prepare, "SOURCE_COMMIT", self.head), contextlib.redirect_stdout(io.StringIO()):
            return prepare.prepare(self.repo, self.private, self.enrollment["registrySHA256"], self.output, self.runner)

    def test_end_to_end_preparation_never_changes_network_or_mounts_keys(self):
        # Untracked operator material must not leak into frozen build inputs.
        (self.repo / ".env").write_text("PASSWORD=DO-NOT-EXPORT-THIS\n")
        (self.repo / "operator-secret.json").write_text("DO-NOT-EXPORT-THIS")
        report = self.run_prepare()
        self.assertEqual(report["result"], "PREPARED")
        self.assertEqual(report["apiTestCount"], 59)
        self.assertNotIn("DO-NOT-EXPORT-THIS", self.output.read_text())
        state = Path(report["privateStateDirectory"])
        self.assertIn("DO-NOT-EXPORT-THIS", (state / "application-containers.private.json").read_text())
        self.assertEqual((state / "application-containers.private.json").stat().st_mode & 0o077, 0)
        self.assertFalse((state / "source/.env").exists())
        self.assertFalse((state / "source/operator-secret.json").exists())
        self.assertFalse((state / "source/services/api/data/identity").exists())
        for _, command, _ in self.commands:
            self.assertFalse(set(command) & {"start", "stop", "restart", "up", "install", "approveformyorg", "commit", "invoke"}, command)
            if command[:2] == ["docker", "run"]:
                self.assertIn("none", command)
                mounts = [command[i + 1] for i, part in enumerate(command[:-1]) if part == "--mount"]
                self.assertEqual(mounts, ["type=bind,source=" + str(state / "source") + ",target=/review,readonly"])

    def test_registry_hash_mismatch_stops_before_any_command(self):
        with self.assertRaisesRegex(prepare.PreparationError, "REGISTRY_DIGEST_MISMATCH"):
            prepare.prepare(self.repo, self.private, "0" * 64, self.output, self.runner)
        self.assertEqual(self.commands, [])

    def test_public_report_strips_secrets_embedded_in_url_settings(self):
        self.probe["settings"]["HAPI_BASE_URL"] = "https://operator:DO-NOT-EXPORT-THIS@hapi.example:8443/fhir?token=DO-NOT-EXPORT-THIS#DO-NOT-EXPORT-THIS"
        self.probe["settings"]["UNEXPECTED_SECRET"] = "DO-NOT-EXPORT-THIS"
        report = self.run_prepare()
        self.assertEqual(report["deployment"]["settings"]["HAPI_BASE_URL"], "https://hapi.example:8443/fhir")
        self.assertNotIn("DO-NOT-EXPORT-THIS", self.output.read_text())

    def test_missing_host_go_uses_isolated_image_without_private_identity_mounts(self):
        with patch.object(prepare.shutil, "which", return_value=None):
            report = self.run_prepare()
        self.assertEqual(report["goToolchainImage"]["id"], "sha256:" + "c" * 64)
        self.assertEqual(report["result"], "PREPARED")
        for step, command, _ in self.commands:
            if step in {"go-tests", "package-chaincode", "calculate-package-id"}:
                self.assertEqual(command[:2], ["docker", "run"])
                self.assertIn("none", command)
                self.assertNotIn("/fabric/organizations", " ".join(command))
                self.assertNotIn(str(self.identity), " ".join(command))
                self.assertNotIn(str(self.private / "credentials.json"), " ".join(command))

    def test_mutable_registry_file_cannot_hide_extra_executable_code(self):
        path = self.repo / prepare.REGISTRY_POLICY
        path.write_text(path.read_text() + "func hidden() {}\n")
        with self.assertRaisesRegex(prepare.PreparationError, "COMPILED_REGISTRY_MISMATCH"):
            self.run_prepare()
        self.assertEqual(self.commands, [])

    def test_changed_user_role_is_rejected_without_exposing_password_hash(self):
        path = self.identity / "users.json"
        users = json.loads(path.read_text()); users["users"][0]["role"] = "Admin"
        path.write_text(json.dumps(users))
        with self.assertRaisesRegex(prepare.PreparationError, "INVALID_USER_ENROLLMENT"):
            self.run_prepare()
        self.assertEqual(self.commands, [])

    def test_changed_gateway_or_peer_definition_prevents_packaging_and_builds(self):
        self.probe["definitions"][prepare.PEERS[-1][0]]["sequence"] = 11
        with self.assertRaisesRegex(prepare.PreparationError, "PEER_DEFINITION_DISAGREEMENT"):
            self.run_prepare()
        self.assertEqual(json.loads(self.output.read_text())["result"], "INCOMPLETE")
        self.assertFalse(any(step.startswith("build-") or step == "package-chaincode" for step, *_ in self.commands))

    def test_gateway_pin_mismatch_is_not_silently_reenrolled(self):
        self.probe["gatewayCertificateSHA256"] = "d" * 64
        with self.assertRaisesRegex(prepare.PreparationError, "GATEWAY_PIN_MISMATCH"):
            self.run_prepare()
        self.assertEqual(self.enrollment["registrySHA256"], prepare.digest((self.identity / "actors.json").read_bytes()))

    def test_failed_tests_preserve_failure_report_and_skip_builds(self):
        self.fail_step = "go-tests"
        with self.assertRaisesRegex(prepare.PreparationError, "COMMAND_FAILED:go-tests"):
            self.run_prepare()
        report = json.loads(self.output.read_text())
        self.assertEqual(report["result"], "INCOMPLETE")
        self.assertFalse(report["servicesChanged"])
        self.assertEqual(report["newLedgerTransactions"], 0)
        self.assertFalse(any(step.startswith("build-") for step, *_ in self.commands))

    def test_other_tracked_changes_are_not_built(self):
        (self.repo / "reviewed.py").write_text("print('unreviewed')\n")
        with self.assertRaisesRegex(prepare.PreparationError, "UNREVIEWED_TRACKED_SOURCE_CHANGES"):
            self.run_prepare()
        self.assertFalse(any(command[0] == "docker" for _, command, _ in self.commands))

    def test_command_failure_console_redacts_raw_output_and_logs_are_private(self):
        logs = self.root / "logs"; logs.mkdir(mode=0o700)
        console = io.StringIO()
        with contextlib.redirect_stdout(console), self.assertRaisesRegex(prepare.PreparationError, "COMMAND_FAILED:control"):
            prepare.Commands(logs).run("control", [sys.executable, "-c", "print('DO-NOT-EXPORT-THIS');raise SystemExit(1)"])
        self.assertNotIn("DO-NOT-EXPORT-THIS", console.getvalue())
        self.assertIn("DO-NOT-EXPORT-THIS", (logs / "control.log").read_text())
        self.assertEqual((logs / "control.log").stat().st_mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
