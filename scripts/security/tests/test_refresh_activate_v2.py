import copy
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.security import refresh_activate_v2 as refresh


class RefreshedBaselineTests(unittest.TestCase):
    def reports(self):
        previous = {"enrollment": {"registrySHA256": "same"}, "composeProject": "fabric", "currentDefinition": {"sequence": 10},
            "deployment": {"gatewayCertificateSHA256": "same", "definitions": {"peer": "same"}},
            "containers": [{"name": "eal-api", "id": "unchanged", "image": "old-running-image", "mounts": [{"Name": "fabric_api_data"}],
                "networks": {"eal_shared": {"aliases": ["api"], "ip": "172.23.0.4"}}}]}
        current = copy.deepcopy(previous)
        current.update({"result": "PREPARED", "apiTestCount": 62, "source": {"commit": refresh.preparation.SOURCE_COMMIT}})
        return previous, current

    def test_refreshed_images_require_fixed_source_and_same_deployment_enrollment(self):
        previous, current = self.reports()
        current["containers"][0]["networks"]["eal_shared"]["ip"] = "172.23.0.8"
        refresh.compare_baseline(previous, current)
        current["enrollment"]["registrySHA256"] = "rotated"
        with self.assertRaisesRegex(refresh.preparation.PreparationError, "BASELINE_CHANGED"):
            refresh.compare_baseline(previous, current)

    def test_data_volume_or_container_replacement_cannot_slip_into_refresh(self):
        previous, current = self.reports()
        current["containers"][0]["mounts"][0]["Name"] = "new-empty-data"
        with self.assertRaisesRegex(refresh.preparation.PreparationError, "CONTAINERS_OR_VOLUMES_CHANGED"):
            refresh.compare_baseline(previous, current)

    def test_reordered_mount_inspection_is_accepted_without_mutating_either_report(self):
        previous, current = self.reports()
        previous["containers"][0]["mounts"] = [
            {"Type": "volume", "Name": "fabric_api_data", "Source": "/volumes/data",
             "Destination": "/app/data", "RW": True, "Propagation": ""},
            {"Type": "bind", "Name": None, "Source": "/opaque/wsl/crypto",
             "Destination": "/fabric/organizations", "RW": False, "Propagation": "rprivate"},
        ]
        current["containers"][0]["mounts"] = copy.deepcopy(previous["containers"][0]["mounts"])[::-1]
        expected_previous, expected_current = copy.deepcopy(previous), copy.deepcopy(current)
        refresh.compare_baseline(previous, current)
        self.assertEqual(previous, expected_previous)
        self.assertEqual(current, expected_current)

    def test_reordering_never_hides_mount_identity_permissions_or_membership_changes(self):
        original = {"Type": "volume", "Name": "fabric_api_data", "Source": "/volumes/data",
                    "Destination": "/app/data", "RW": True, "Propagation": ""}
        other = {"Type": "bind", "Source": "/opaque/crypto", "Destination": "/fabric/organizations", "RW": False}
        changes = {"Type": "bind", "Name": "empty-data", "Source": "/other/data",
                   "Destination": "/other/data", "RW": False, "Propagation": "rshared"}
        for key, value in changes.items():
            with self.subTest(field=key):
                previous, current = self.reports()
                previous["containers"][0]["mounts"] = [copy.deepcopy(original), copy.deepcopy(other)]
                current["containers"][0]["mounts"] = [copy.deepcopy(other), {**original, key: value}]
                with self.assertRaisesRegex(refresh.preparation.PreparationError, "CONTAINERS_OR_VOLUMES_CHANGED"):
                    refresh.compare_baseline(previous, current)
        for mounts in ([other], [other, original, original]):
            with self.subTest(mount_count=len(mounts)):
                previous, current = self.reports()
                previous["containers"][0]["mounts"] = [original, other]
                current["containers"][0]["mounts"] = mounts
                with self.assertRaisesRegex(refresh.preparation.PreparationError, "CONTAINERS_OR_VOLUMES_CHANGED"):
                    refresh.compare_baseline(previous, current)

    def test_mount_normalization_does_not_relax_container_or_network_guards(self):
        for key, value in (("id", "replacement"), ("image", "replacement"),
                           ("networks", {"other-network": {"aliases": ["api"]}})):
            with self.subTest(field=key):
                previous, current = self.reports()
                current["containers"][0][key] = value
                with self.assertRaisesRegex(refresh.preparation.PreparationError, "CONTAINERS_OR_VOLUMES_CHANGED"):
                    refresh.compare_baseline(previous, current)

    def test_old_59_test_image_or_wrong_source_cannot_be_activated(self):
        previous, current = self.reports(); current["apiTestCount"] = 59
        with self.assertRaisesRegex(refresh.preparation.PreparationError, "FIXED_PREPARATION_REQUIRED"):
            refresh.compare_baseline(previous, current)

    def test_normal_git_switch_preserves_dirty_enrolled_registry_and_ignored_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory); policy = repo / refresh.preparation.REGISTRY_POLICY
            policy.parent.mkdir(parents=True); policy.write_text("original empty registry\n")
            (repo / ".gitignore").write_text("identity/\n")
            (repo / "api.py").write_text("old\n")
            def git(*args): return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL, text=True).strip()
            git("init", "-q");git("add", ".");git("-c", "user.name=Test", "-c", "user.email=t@example.invalid", "commit", "-qm", "Old")
            old = git("rev-parse", "HEAD")
            (repo / "api.py").write_text("fixed\n");git("add", ".");git("-c", "user.name=Test", "-c", "user.email=t@example.invalid", "commit", "-qm", "Fix")
            target = git("rev-parse", "HEAD");git("switch", "--detach", old)
            policy.write_text("six enrolled public keys\n")
            identity = repo / "identity";identity.mkdir();(identity / "users.json").write_text("private server hashes")
            git("switch", "--detach", target)
            self.assertEqual(policy.read_text(), "six enrolled public keys\n")
            self.assertEqual((identity / "users.json").read_text(), "private server hashes")
            self.assertEqual((repo / "api.py").read_text(), "fixed\n")


class ExistingFixedPreparationTests(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory)
        private = root / "private"; private.mkdir(mode=0o700)
        previous, current = RefreshedBaselineTests().reports()
        previous.update({"schema": "EAL_V2_ACTIVATION_PREPARATION_V1", "result": "PREPARED",
                         "source": {"commit": refresh.OLD_SOURCE},
                         "privateStateDirectory": str(private / "original")})
        previous["enrollment"]["identityDirectory"] = str(root / "repo/services/api/data/identity")
        current["enrollment"] = copy.deepcopy(previous["enrollment"])
        current.update({"schema": previous["schema"], "privateStateDirectory": str(private / "fixed")})
        old_file, fixed_file = root / "old.json", root / "fixed.json"
        old_file.write_text(json.dumps(previous)); fixed_file.write_text(json.dumps(current))
        old_hash = refresh.preparation.digest(old_file.read_bytes())
        fixed_hash = refresh.preparation.digest(fixed_file.read_bytes())
        argv = ["refresh_activate_v2.py", "--previous-report", str(old_file), "--previous-sha256", old_hash,
                "--prepared-report", str(fixed_file), "--prepared-sha256", fixed_hash]
        return private, previous, current, old_file, fixed_file, old_hash, fixed_hash, argv

    def test_reviewed_fixed_build_is_reused_and_journaled_without_another_build(self):
        with tempfile.TemporaryDirectory() as directory:
            private, previous, current, _, fixed_file, old_hash, fixed_hash, argv = self.fixture(directory)
            with patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()), \
                 patch.object(refresh.preparation, "verify_enrollment", return_value=previous["enrollment"]), \
                 patch.object(refresh, "switch_reviewed_source"), \
                 patch.object(refresh.preparation, "prepare", side_effect=AssertionError("must not rebuild")) as build, \
                 patch.object(refresh.activation, "validate_prepared", return_value=Path(current["privateStateDirectory"])) as validate, \
                 patch.object(refresh.subprocess, "call", return_value=17) as activate:
                self.assertEqual(refresh.main(), 17)
                journal = private / ("refresh-activation-" + refresh.preparation.SOURCE_COMMIT[:12]) / "refresh-journal.json"
                self.assertEqual(json.loads(journal.read_text()), {
                    "previousSHA256": old_hash, "reportPath": str(fixed_file), "reportSHA256": fixed_hash})
                self.assertEqual(journal.stat().st_mode & 0o077, 0)
                # A later resume selects exactly the same report and lifecycle
                # journal, rather than creating a new preparation/transaction.
                self.assertEqual(refresh.main(), 17)
                build.assert_not_called()
                self.assertEqual(validate.call_count, 2)
                self.assertEqual(activate.call_count, 2)
                for called in activate.call_args_list:
                    command = called.args[0]
                    self.assertEqual(command[command.index("--report") + 1], str(fixed_file))
                    self.assertEqual(command[command.index("--report-sha256") + 1], fixed_hash)

    def test_modified_fixed_report_is_rejected_before_artifact_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            private, previous, _, _, fixed_file, _, fixed_hash, _ = self.fixture(directory)
            fixed_file.write_text(fixed_file.read_text() + "\n")
            with patch.object(refresh.activation, "validate_prepared") as validate:
                with self.assertRaisesRegex(refresh.preparation.PreparationError, "FIXED_REPORT_DIGEST_MISMATCH"):
                    refresh.read_reviewed_preparation(fixed_file, fixed_hash, previous, private)
                validate.assert_not_called()

    def test_reuse_still_checks_private_frozen_artifacts_and_enrollment(self):
        with tempfile.TemporaryDirectory() as directory:
            private, previous, _, _, fixed_file, _, fixed_hash, _ = self.fixture(directory)
            with patch.object(refresh.activation, "validate_prepared",
                    side_effect=refresh.preparation.PreparationError("PREPARED_PACKAGE_CHANGED")) as validate:
                with self.assertRaisesRegex(refresh.preparation.PreparationError, "PREPARED_PACKAGE_CHANGED"):
                    refresh.read_reviewed_preparation(fixed_file, fixed_hash, previous, private)
                validate.assert_called_once()

    def test_other_private_directory_or_changed_baseline_is_rejected(self):
        for changed in ("privateStateDirectory", "enrollment"):
            with self.subTest(field=changed), tempfile.TemporaryDirectory() as directory:
                private, previous, current, _, fixed_file, _, _, _ = self.fixture(directory)
                if changed == "privateStateDirectory":
                    current[changed] = str(Path(directory) / "other/fixed")
                else:
                    current[changed]["registrySHA256"] = "rotated"
                fixed_file.write_text(json.dumps(current))
                fixed_hash = refresh.preparation.digest(fixed_file.read_bytes())
                with patch.object(refresh.activation, "validate_prepared") as validate:
                    with self.assertRaises(refresh.preparation.PreparationError):
                        refresh.read_reviewed_preparation(fixed_file, fixed_hash, previous, private)
                    validate.assert_not_called()

    def test_conflicting_refresh_journal_cannot_select_a_second_activation(self):
        with tempfile.TemporaryDirectory() as directory:
            private, previous, _, _, fixed_file, old_hash, _, argv = self.fixture(directory)
            journal_dir = private / ("refresh-activation-" + refresh.preparation.SOURCE_COMMIT[:12])
            journal_dir.mkdir(mode=0o700)
            refresh.activation.atomic_json(journal_dir / "refresh-journal.json", {
                "previousSHA256": old_hash, "reportPath": str(fixed_file), "reportSHA256": "other-report"})
            with patch.object(sys, "argv", argv), \
                 patch.object(refresh.preparation, "verify_enrollment", return_value=previous["enrollment"]), \
                 patch.object(refresh, "switch_reviewed_source"), \
                 patch.object(refresh.preparation, "prepare") as build, \
                 patch.object(refresh.subprocess, "call") as activate:
                with self.assertRaisesRegex(refresh.preparation.PreparationError, "JOURNAL_PREPARATION_CONFLICT"):
                    refresh.main()
                build.assert_not_called(); activate.assert_not_called()
                self.assertEqual(json.loads((journal_dir / "refresh-journal.json").read_text())["reportSHA256"], "other-report")

    def test_reuse_options_must_include_both_path_and_digest(self):
        for option, value in (("--prepared-report", "/unused/fixed.json"), ("--prepared-sha256", "0" * 64)):
            with self.subTest(option=option), patch.object(sys, "argv", ["refresh_activate_v2.py",
                    "--previous-report", "/unused/old.json", "--previous-sha256", "0" * 64, option, value]), \
                 redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    refresh.main()
                self.assertEqual(error.exception.code, 2)


if __name__ == "__main__": unittest.main()
