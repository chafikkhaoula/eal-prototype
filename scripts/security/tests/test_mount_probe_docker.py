"""Real Docker regression for read-only parents with nested identity mounts.

Opt in only on an isolated CI/test daemon. Creates synthetic, uniquely named
containers/volumes; never connects to Fabric or starts an EAL application.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid

from scripts.security import activate_prepared_v2 as module


@unittest.skipUnless(os.environ.get("EAL_DOCKER_INTEGRATION") == "1", "isolated Docker daemon opt-in required")
class NestedReadOnlyProbeDockerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.build_dir.cleanup)
        context = Path(cls.build_dir.name)
        (context / "Dockerfile").write_text("FROM python:3.12-slim\nRUN mkdir -p /app/data /fabric/config /fabric/organizations\n")
        cls.tag = "eal-mount-probe-test:" + uuid.uuid4().hex
        subprocess.run(["docker", "build", "--tag", cls.tag, str(context)], check=True, timeout=240)
        cls.addClassCleanup(lambda: subprocess.run(["docker", "image", "rm", cls.tag], capture_output=True, timeout=30))
        cls.image = subprocess.check_output(["docker", "image", "inspect", cls.tag, "--format", "{{.Id}}"], text=True).strip()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.containers, self.volumes = [], []
        endpoint = os.environ.get("DOCKER_HOST") or json.loads(subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}}"], text=True))
        self.engine = module.Engine(endpoint)
        self.addCleanup(self.cleanup_resources)
        token = uuid.uuid4().hex
        self.owner = hashlib.sha256(token.encode()).hexdigest()
        self.prefix = "eal-mount-regression-" + token
        self.activation = module.Activation.__new__(module.Activation)
        self.activation.engine = self.engine
        self.activation.report = {"images": {"api": {"id": self.image}}}
        self.activation.state = {"objects": {}, "approvals": {}}
        self.activation.owner = self.owner
        self.activation.path = self.root / "journal.json"
        self.activation.calls = module.Calls(self.root / "logs")
        self.paths = sorted(module.DESKTOP_BIND_DESTINATIONS)
        mounts = []
        for destination in self.paths:
            source = self.root / destination.rsplit("/", 1)[-1]
            source.mkdir()
            (source / "synthetic.txt").write_text("synthetic fixture only")
            mounts.append({"Type": "bind", "Source": str(source), "Target": destination, "ReadOnly": True})
        for suffix in ("data", "identity"):
            name = self.prefix + "-" + suffix
            self.engine.call("POST", "/volumes/create", {"Name": name})
            self.volumes.append(name)
        mounts.append({"Type": "volume", "Source": self.volumes[0], "Target": "/app/data",
                       "ReadOnly": False, "VolumeOptions": {"NoCopy": True}})
        self.old = self.create("old", {"Mounts": mounts})
        self.candidate = self.create("candidate", {"VolumesFrom": [self.old], "Mounts": [{
            "Type": "volume", "Source": self.volumes[1], "Target": "/app/data/identity",
            "ReadOnly": True, "VolumeOptions": {"NoCopy": True}}]})

    def create(self, suffix, host):
        identifier = self.engine.call("POST", "/containers/create?name=" + self.prefix + "-" + suffix, {
            "Image": self.image, "Cmd": module.PROBE_SLEEP,
            "HostConfig": {"NetworkMode": "none", "RestartPolicy": {"Name": "no"}, **host}})["Id"]
        self.containers.append(identifier)
        return identifier

    def cleanup_resources(self):
        identifiers = list(self.activation.state["objects"].values()) + list(reversed(self.containers))
        for identifier in identifiers:
            self.engine.call("DELETE", "/containers/" + identifier + "?force=1", missing=True)
        for name in reversed(self.volumes):
            self.engine.call("DELETE", "/volumes/" + name, missing=True)
        self.temporary.cleanup()

    def assert_original_data_untouched(self):
        output = subprocess.check_output(["docker", "run", "--rm", "--network", "none", "--read-only",
            "--volumes-from", self.old + ":ro", "--entrypoint", "python", self.image, "-c",
            "import os; print(os.listdir('/app/data'))"], text=True, timeout=30).strip()
        self.assertEqual(output, "[]")
        for identifier in (self.old, self.candidate):
            self.assertEqual(self.engine.inspect(identifier)["State"]["Status"], "created")

    def test_created_candidate_with_nested_identity_can_be_checked_without_writing_parent(self):
        self.assert_original_data_untouched()
        old = self.engine.inspect(self.old)
        candidate = self.engine.inspect(self.candidate)
        self.assertTrue(self.activation.verify_desktop_bind_aliases(old, candidate, self.paths))
        self.assert_original_data_untouched()
        for identifier in self.activation.state["objects"].values():
            probe = self.engine.inspect(identifier)
            self.assertFalse(probe["State"]["Running"])
            self.assertEqual(probe["State"]["ExitCode"], 0)
            mounts = {m["Destination"]: m for m in probe["Mounts"]}
            self.assertEqual(mounts["/app/data"]["Type"], "tmpfs")
            self.assertIs(mounts["/app/data"]["RW"], True)
            self.assertTrue(all(m["RW"] is False for path, m in mounts.items() if path != "/app/data"))

    def test_resume_reuses_owned_probes_and_preserves_preexisting_failed_slot(self):
        self.activation.state["objects"]["mount-probe-api"] = self.candidate
        old, candidate = self.engine.inspect(self.old), self.engine.inspect(self.candidate)
        self.assertTrue(self.activation.verify_desktop_bind_aliases(old, candidate, self.paths))
        recorded = dict(self.activation.state["objects"])
        self.activation.state = json.loads(self.activation.path.read_text())
        self.assertTrue(self.activation.verify_desktop_bind_aliases(old, candidate, self.paths))
        self.assertEqual(self.activation.state["objects"], recorded)
        self.assertEqual(recorded["mount-probe-api"], self.candidate)
        self.assert_original_data_untouched()


if __name__ == "__main__": unittest.main()
