import copy
from pathlib import Path
import subprocess
import tempfile
import unittest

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


if __name__ == "__main__": unittest.main()
