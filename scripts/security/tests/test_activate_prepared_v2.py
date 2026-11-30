"""Operator correctness boundaries. Docker/Fabric calls here are simulated."""
import copy
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts.security import activate_prepared_v2 as module


def definition(sequence=10):
    return {"sequence": sequence, "version": "1.10" if sequence == 10 else "1.11", "endorsement_plugin": "escc",
        "validation_plugin": "vscc", "validation_parameter": module.POLICY, "collections": {},
        "approvals": {msp: True for msp in module.MSPS}}


def old_container():
    return {"Id": "old-id", "Name": "/eal-api", "Image": "sha256:old", "Config": {
        "Env": ["PYTHON_VERSION=3.11", "HAPI_BASE_URL=http://hapi-fhir:8080/fhir", "PASSWORD=literal$secret"],
        "Image": "old-tag", "Cmd": ["sh", "-c", "export PATH=/fabric/bin:$PATH; exec uvicorn app.main:app"],
        "Entrypoint": None, "Labels": {"com.docker.compose.project": "fabric", "com.docker.compose.service": "api"}, "User": ""},
        "HostConfig": {"RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
            "PortBindings": {"8000/tcp": [{"HostIp": "", "HostPort": "8000"}]}, "Memory": 123456,
            "Binds": ["opaque:/fabric/bin:ro"], "Mounts": [], "NetworkMode": "eal_shared", "ExtraHosts": []},
        "NetworkSettings": {"Networks": {"eal_shared": {"Aliases": ["eal-api", "api"], "IPAddress": "172.23.0.4"},
            "fabric_test": {"Aliases": ["eal-api", "api"], "IPAddress": "172.19.0.2"}}},
        "Mounts": [{"Destination": "/fabric/bin", "Type": "bind", "Name": None, "Source": "/run/desktop/opaque", "RW": False},
            {"Destination": "/app/data", "Type": "volume", "Name": "fabric_api_data", "Source": "/var/lib/docker/volumes/fabric_api_data/_data", "RW": True}]}


class CloneBoundaries(unittest.TestCase):
    def test_exact_environment_ports_network_aliases_and_mount_donor_are_preserved(self):
        old = old_container()
        previous = {"Config": {"Env": ["PYTHON_VERSION=3.11"], "Cmd": ["uvicorn"], "Entrypoint": None}}
        image = {"Id": "sha256:new", "Config": {"Env": ["PYTHON_VERSION=3.12"], "Cmd": ["uvicorn-new"], "Entrypoint": None}}
        original = copy.deepcopy(old)
        mounts = [{"Type": "volume", "Source": "public-enrollment", "Target": "/app/data/identity", "ReadOnly": True}]
        body = module.clone_body(old, previous, image, {"EAL_AUTH_SECRET": "new$literal$secret"}, mounts, "owner")
        env = dict(item.split("=", 1) for item in body["Env"])
        self.assertEqual(env["PYTHON_VERSION"], "3.12")
        self.assertEqual(env["PASSWORD"], "literal$secret")
        self.assertEqual(env["EAL_AUTH_SECRET"], "new$literal$secret")
        self.assertEqual(body["Cmd"], old["Config"]["Cmd"])
        self.assertEqual(body["HostConfig"]["PortBindings"], old["HostConfig"]["PortBindings"])
        self.assertEqual(body["HostConfig"]["Memory"], old["HostConfig"]["Memory"])
        self.assertIsNone(body["HostConfig"]["Binds"])
        self.assertEqual(body["HostConfig"]["VolumesFrom"], ["old-id"])
        self.assertEqual(body["HostConfig"]["Mounts"], mounts)
        self.assertEqual(body["NetworkingConfig"]["EndpointsConfig"]["fabric_test"]["Aliases"], ["eal-api", "api"])
        self.assertNotIn("IPAddress", body["NetworkingConfig"]["EndpointsConfig"]["fabric_test"])
        self.assertEqual(old, original)

    def test_opaque_readonly_bind_and_data_volume_cannot_silently_change(self):
        old = old_container(); candidate = copy.deepcopy(old)
        module.inherited_mounts_match(old, candidate, {})
        candidate["Mounts"][0]["RW"] = True
        with self.assertRaisesRegex(module.PreparationError, "PRESERVED_MOUNT_MISMATCH"):
            module.inherited_mounts_match(old, candidate, {})
        candidate = copy.deepcopy(old); candidate["Mounts"][1]["Name"] = "different_data"
        with self.assertRaises(module.PreparationError): module.inherited_mounts_match(old, candidate, {})

    def test_partial_restart_policy_maintenance_is_resumable_but_config_drift_is_not(self):
        old = old_container(); actual = copy.deepcopy(old)
        module.verify_original_container(old, actual, True)
        actual["HostConfig"]["RestartPolicy"] = {"Name": "no", "MaximumRetryCount": 0}
        module.verify_original_container(old, actual, True)
        actual["HostConfig"]["PortBindings"]["8000/tcp"][0]["HostPort"] = "9000"
        with self.assertRaisesRegex(module.PreparationError, "HOST_CONFIGURATION_CHANGED"):
            module.verify_original_container(old, actual, True)

    def test_foreign_namespace_or_autoremove_is_rejected_before_replacement(self):
        old = old_container(); old["HostConfig"]["AutoRemove"] = True
        with self.assertRaises(module.PreparationError): module.clone_body(old, {"Config": {}}, {"Id": "new", "Config": {}}, {}, [], "owner")
        old = old_container(); old["HostConfig"]["NetworkMode"] = "container:unrelated"
        with self.assertRaises(module.PreparationError): module.clone_body(old, {"Config": {}}, {"Id": "new", "Config": {}}, {}, [], "owner")


def desktop_alias_containers():
    old = old_container()
    old["Mounts"] += [{"Destination": destination, "Type": "bind", "Name": None,
        "Source": "/home/khcha/fabric-samples/" + suffix, "RW": False, "Propagation": "rprivate"}
        for destination, suffix in (("/fabric/config", "config"), ("/fabric/organizations", "test-network/organizations"))]
    candidate = copy.deepcopy(old)
    candidate["Id"] = "candidate-id"
    candidate["HostConfig"]["VolumesFrom"] = [old["Id"]]
    for mount in candidate["Mounts"]:
        if mount["Destination"] in module.DESKTOP_BIND_DESTINATIONS:
            mount["Source"] = "/run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/Ubuntu/" + "a" * 64
    return old, candidate


class DesktopBindProofBoundaries(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.activation = module.Activation.__new__(module.Activation)
        self.activation.owner = "a" * 64
        self.activation.path = Path(self.temp.name) / "journal.json"
        self.activation.state = {"objects": {}, "approvals": {}}
        self.activation.report = {"images": {"api": {"id": "sha256:prepared"}}}
        self.paths = sorted(module.DESKTOP_BIND_DESTINATIONS)
        self.fingerprints = {path: {"device": 2049, "inode": 123 + i, "entries": 2,
            "bytes": 300, "sha256": "b" * 64} for i, path in enumerate(self.paths)}
        self.probe = {"Id": "probe-id", "Config": {"Cmd": module.PROBE_SLEEP, "Entrypoint": None},
            "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True,
                "VolumesFrom": ["donor-id:ro"], "Mounts": [{key: copy.deepcopy(value)
                    for key, value in module.PROBE_DATA_TMPFS.items() if key != "ReadOnly"}],
                "PortBindings": {}, "Privileged": False},
            "Mounts": [{"Destination": path, "Type": "bind", "RW": False} for path in self.paths] +
                [{"Destination": "/app/data", "Type": "tmpfs", "Source": "", "RW": True}]}
        self.activation.checked_object = Mock(return_value="probe-id")
        self.activation.engine = Mock()
        self.activation.engine.inspect.return_value = self.probe
        self.activation.start, self.activation.stop = Mock(), Mock()
        self.activation.exec = Mock(return_value=json.dumps(self.fingerprints))

    def tearDown(self): self.temp.cleanup()

    def test_observed_desktop_aliases_require_the_exact_donor_and_a_successful_proof(self):
        old, candidate = desktop_alias_containers()
        with self.assertRaisesRegex(module.PreparationError, "PRESERVED_MOUNT_MISMATCH"):
            module.inherited_mounts_match(old, candidate, {})
        verify = Mock(return_value=True)
        module.inherited_mounts_match(old, candidate, {}, bind_alias_verifier=verify)
        verify.assert_called_once_with(old, candidate, self.paths)
        verify.return_value = False
        with self.assertRaisesRegex(module.PreparationError, "BIND_ALIAS_PROOF_FAILED"):
            module.inherited_mounts_match(old, candidate, {}, bind_alias_verifier=verify)

    def test_source_exception_never_accepts_other_paths_writable_mounts_or_wrong_donors(self):
        for change in ("path", "writable", "donor", "propagation", "type", "volume", "destination"):
            with self.subTest(change=change):
                old, candidate = desktop_alias_containers()
                actual = candidate["Mounts"][-1]
                if change == "path": actual["Source"] = "/unrelated/crypto"
                elif change == "writable": actual["RW"] = True
                elif change == "donor": candidate["HostConfig"]["VolumesFrom"] = ["other-id"]
                elif change == "propagation": actual["Propagation"] = "rshared"
                elif change == "type": actual["Type"] = "volume"
                elif change == "volume": candidate["Mounts"][1]["Source"] = "/var/lib/docker/volumes/other/_data"
                else: old["Mounts"][-1]["Destination"] = actual["Destination"] = "/unreviewed/crypto"
                verify = Mock(return_value=True)
                with self.assertRaisesRegex(module.PreparationError, "PRESERVED_MOUNT_MISMATCH"):
                    module.inherited_mounts_match(old, candidate, {}, bind_alias_verifier=verify)
                verify.assert_not_called()

    def test_probe_inherits_readonly_from_the_existing_container_without_network_or_ports(self):
        result = self.activation.mount_fingerprint("donor-id", self.paths, "mount-probe-old")
        self.assertEqual(result, self.fingerprints)
        body = self.activation.checked_object.call_args.args[1]
        self.assertEqual(body["Image"], "sha256:prepared")
        self.assertEqual(body["HostConfig"]["VolumesFrom"], ["donor-id:ro"])
        self.assertEqual(body["HostConfig"]["NetworkMode"], "none")
        self.assertIs(body["HostConfig"]["ReadonlyRootfs"], True)
        self.assertEqual(body["HostConfig"]["Mounts"], [module.PROBE_DATA_TMPFS])
        self.assertEqual(self.activation.checked_object.call_args.args[2], "mount-probe-old-v2")
        self.assertNotIn("Env", body)
        self.assertNotIn("PortBindings", body["HostConfig"])
        self.activation.start.assert_called_once_with("probe-id")
        self.activation.stop.assert_called_once_with("probe-id")
        self.assertEqual(self.activation.exec.call_args.args[3], {"paths": self.paths})

    def test_writable_persistent_parent_or_identity_mount_is_never_accepted_as_tmpfs(self):
        original = copy.deepcopy(self.probe)
        for field in ("persistent", "override", "identity"):
            with self.subTest(field=field):
                probe = copy.deepcopy(original)
                if field == "persistent":
                    probe["Mounts"][-1].update({"Type": "volume", "Source": "/volumes/data"})
                elif field == "override":
                    probe["HostConfig"]["Mounts"][0]["TmpfsOptions"]["SizeBytes"] *= 2
                else:
                    probe["Mounts"].append({"Destination": "/app/data/identity", "Type": "volume", "RW": True})
                self.activation.engine.inspect.return_value = probe
                with self.assertRaises(module.PreparationError):
                    self.activation.mount_fingerprint("donor-id", self.paths, "mount-probe-old")
                self.activation.start.assert_not_called()

    def test_failed_old_probe_journal_slot_is_retained_and_not_reused(self):
        self.activation.state["objects"]["mount-probe-api"] = "failed-v1-probe"
        self.activation.mount_fingerprint("donor-id", self.paths, "mount-probe-api")
        self.assertEqual(self.activation.state["objects"]["mount-probe-api"], "failed-v1-probe")
        self.assertEqual(self.activation.checked_object.call_args.args[2], "mount-probe-api-v2")

    def test_explicit_readonly_tmpfs_override_cannot_hide_in_omitted_default_handling(self):
        self.probe["HostConfig"]["Mounts"][0]["ReadOnly"] = True
        with self.assertRaisesRegex(module.PreparationError, "MOUNT_PROBE_TMPFS_CHANGED"):
            self.activation.mount_fingerprint("donor-id", self.paths, "mount-probe-api")
        self.activation.start.assert_not_called()

    def test_modified_or_writable_probe_is_rejected_before_starting(self):
        original = copy.deepcopy(self.probe)
        for field in ("network", "root", "donor", "ports", "mount"):
            with self.subTest(field=field):
                probe = copy.deepcopy(original)
                if field == "network": probe["HostConfig"]["NetworkMode"] = "fabric_test"
                elif field == "root": probe["HostConfig"]["ReadonlyRootfs"] = False
                elif field == "donor": probe["HostConfig"]["VolumesFrom"] = ["other-id:ro"]
                elif field == "ports": probe["HostConfig"]["PortBindings"] = {"8000/tcp": [{"HostPort": "8000"}]}
                else: probe["Mounts"][0]["RW"] = True
                self.activation.engine.inspect.return_value = probe
                with self.assertRaises(module.PreparationError):
                    self.activation.mount_fingerprint("donor-id", self.paths, "mount-probe-old")
                self.activation.start.assert_not_called()

    def test_read_failure_stops_the_probe_and_does_not_record_alias_approval(self):
        self.activation.exec.side_effect = module.PreparationError("FINGERPRINT_READ_FAILED")
        with self.assertRaisesRegex(module.PreparationError, "FINGERPRINT_READ_FAILED"):
            self.activation.mount_fingerprint("donor-id", self.paths, "mount-probe-old")
        self.activation.stop.assert_called_once_with("probe-id")
        self.assertNotIn("verifiedBindAliases", self.activation.state)

    def test_alias_proof_requires_both_filesystem_identity_and_content(self):
        old, candidate = desktop_alias_containers()
        for field in ("device", "inode", "sha256"):
            with self.subTest(field=field):
                other = copy.deepcopy(self.fingerprints)
                value = other[self.paths[0]][field]
                other[self.paths[0]][field] = "c" * 64 if field == "sha256" else value + 1
                self.activation.mount_fingerprint = Mock(side_effect=[self.fingerprints, other])
                with self.assertRaisesRegex(module.PreparationError, "FILESYSTEM_OR_CONTENT_CHANGED"):
                    self.activation.verify_desktop_bind_aliases(old, candidate, self.paths)
                self.assertNotIn("verifiedBindAliases", self.activation.state)

    def test_verified_aliases_are_journaled_and_rechecked_on_resume_even_if_old_api_is_stopped(self):
        old, candidate = desktop_alias_containers()
        old["State"] = {"Running": False}
        self.activation.mount_fingerprint = Mock(return_value=self.fingerprints)
        with redirect_stdout(io.StringIO()):
            self.assertTrue(self.activation.verify_desktop_bind_aliases(old, candidate, self.paths))
            self.assertTrue(self.activation.verify_desktop_bind_aliases(old, candidate, self.paths))
        self.assertEqual(self.activation.mount_fingerprint.call_count, 4)
        self.assertEqual(self.activation.mount_fingerprint.call_args_list[0].args,
                         ("old-id", self.paths, "mount-probe-old"))
        self.assertEqual(self.activation.mount_fingerprint.call_args_list[1].args,
                         ("candidate-id", self.paths, "mount-probe-api"))
        self.assertEqual(json.loads(self.activation.path.read_text())["verifiedBindAliases"], self.fingerprints)


class RealMountFingerprintTests(unittest.TestCase):
    def scan(self, root, check=True):
        result = subprocess.run([sys.executable, "-c", module.BIND_FINGERPRINT_CODE],
            input=json.dumps({"paths": [str(root)]}), text=True, capture_output=True, check=check)
        return result if not check else json.loads(result.stdout)[str(root)]

    def test_real_tree_scan_is_deterministic_and_never_returns_file_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / "keys").mkdir()
            (root / "keys/private-key.pem").write_text("PRIVATE-KEY-CONTENT-DO-NOT-EXPORT")
            first = self.scan(root); second = self.scan(root)
            self.assertEqual(first, second)
            self.assertEqual(first["inode"], root.stat().st_ino)
            self.assertNotIn("PRIVATE-KEY-CONTENT-DO-NOT-EXPORT", json.dumps(first))
            (root / "keys/private-key.pem").write_text("DIFFERENT-PRIVATE-KEY")
            self.assertNotEqual(first["sha256"], self.scan(root)["sha256"])

    def test_identical_copied_content_does_not_prove_the_same_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            a, b = Path(directory) / "a", Path(directory) / "b"
            a.mkdir(); (a / "certificate.pem").write_text("certificate")
            shutil.copytree(a, b, copy_function=shutil.copy2)
            first, copied = self.scan(a), self.scan(b)
            self.assertEqual(first["sha256"], copied["sha256"])
            self.assertNotEqual((first["device"], first["inode"]), (copied["device"], copied["inode"]))

    def test_symlink_targets_are_recorded_without_reading_outside_the_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"; root.mkdir()
            outside = Path(directory) / "outside"; outside.write_text("outside secret")
            (root / "link").symlink_to(outside)
            first = self.scan(root)
            outside.write_text("changed outside secret")
            self.assertEqual(first, self.scan(root))
            alias = Path(directory) / "alias"; alias.symlink_to(root)
            self.assertNotEqual(self.scan(alias, check=False).returncode, 0)

    def test_special_files_are_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); os.mkfifo(root / "fifo")
            result = self.scan(root, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SPECIAL_FILE_REJECTED", result.stderr)


class LifecycleJournalBoundaries(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name)
        self.activation = module.Activation.__new__(module.Activation)
        self.activation.state = {"objects": {}, "approvals": {}}
        self.activation.path = self.root / "journal.json"
        self.activation.owner = "a" * 64
        self.activation.package = "receipts_1.11:" + "b" * 64
        self.activation.settings = {"FABRIC_CRYPTO_BASE": "/fabric/organizations", "FABRIC_ORDERER_ADDRESS": "orderer.example.com:7050",
            "FABRIC_ORDERER_TLS_HOSTNAME": "orderer.example.com", "FABRIC_ORDERER_CA": "/fabric/ca.crt"}
        self.activation.definitions = lambda: {name: definition() for name, *_ in module.PEERS}

    def tearDown(self): self.temp.cleanup()

    def test_commit_intent_precedes_send_and_lost_reply_never_causes_rebroadcast(self):
        sent = []
        def worker(peer, operation, args):
            self.assertTrue(json.loads(self.activation.path.read_text())["commitIntent"])
            sent.append(operation)
            raise module.PreparationError("LOST_REPLY")
        self.activation.worker = worker
        with self.assertRaisesRegex(module.PreparationError, "LOST_REPLY"): self.activation.commit_once()
        self.activation.wait_definitions = Mock(side_effect=module.PreparationError("NOT_OBSERVED"))
        with self.assertRaisesRegex(module.PreparationError, "NOT_OBSERVED"): self.activation.commit_once()
        self.assertEqual(sent, ["commit"])
        self.activation.definitions = lambda: {name: definition(11) for name, *_ in module.PEERS}
        self.activation.commit_once()
        self.assertTrue(self.activation.state["definitionConfirmed"])
        self.assertEqual(sent, ["commit"])

    def test_unknown_already_committed_definition_cannot_be_adopted_silently(self):
        self.activation.definitions = lambda: {name: definition(11) for name, *_ in module.PEERS}
        self.activation.worker = Mock()
        with self.assertRaisesRegex(module.PreparationError, "UNRECORDED_TARGET"): self.activation.commit_once()
        self.activation.worker.assert_not_called()

    def test_partial_propagation_reconciles_reads_without_sending_again(self):
        self.activation.state["commitIntent"] = True
        values = {name: definition(11) for name, *_ in module.PEERS}; values[module.PEERS[-1][0]] = definition()
        self.activation.definitions = lambda: values
        self.activation.wait_definitions = Mock(return_value={name: definition(11) for name, *_ in module.PEERS})
        self.activation.worker = Mock()
        self.activation.commit_once()
        self.activation.wait_definitions.assert_called_once_with(11)
        self.activation.worker.assert_not_called()

    def test_approval_intent_precedes_send_and_unknown_result_is_not_retried(self):
        self.activation.cli = Mock(return_value={"installed_chaincodes": [{"package_id": self.activation.package}]})
        self.activation.approved = Mock(return_value=False)
        sent = []
        def worker(peer, operation, args):
            self.assertTrue(json.loads(self.activation.path.read_text())["approvals"]["Org1MSP"]["submitted"])
            sent.append(operation); raise module.PreparationError("LOST_APPROVAL_REPLY")
        self.activation.worker = worker
        with self.assertRaisesRegex(module.PreparationError, "LOST_APPROVAL_REPLY"): self.activation.install_and_approve()
        with self.assertRaisesRegex(module.PreparationError, "APPROVAL_SUBMISSION_UNRESOLVED"): self.activation.install_and_approve()
        self.assertEqual(sent, ["approveformyorg"])

    def test_network_error_is_not_mistaken_for_absent_approval(self):
        self.activation.worker = Mock(return_value={"code": 1, "stdout": "", "stderr": "SERVICE_UNAVAILABLE: no Raft leader"})
        with self.assertRaisesRegex(module.PreparationError, "QUERY_APPROVED_UNAVAILABLE"):
            self.activation.approved(module.PEERS[0][0])
        self.activation.worker.return_value["stderr"] = "query failed with status: 500 - could not fetch approved chaincode definition (name: 'receipts', sequence: '11') on channel 'mychannel'"
        self.assertFalse(self.activation.approved(module.PEERS[0][0]))

    def test_approval_binds_exact_package_and_policy_for_each_org(self):
        value = definition(11); value["source"] = {"Type": {"LocalPackage": {"package_id": self.activation.package}}}
        self.activation.worker = Mock(return_value={"code": 0, "stdout": json.dumps(value), "stderr": ""})
        self.assertTrue(self.activation.approved(module.PEERS[0][0]))
        value["source"]["Type"]["LocalPackage"]["package_id"] = "different-package"
        self.activation.worker.return_value["stdout"] = json.dumps(value)
        with self.assertRaisesRegex(module.PreparationError, "TARGET_APPROVAL_MISMATCH"):
            self.activation.approved(module.PEERS[0][0])

    def test_renamed_candidate_is_reused_by_recorded_id_after_power_loss(self):
        self.activation.state["objects"]["api"] = "candidate-id"
        self.activation.engine = Mock()
        self.activation.engine.inspect.return_value = {"Id": "candidate-id", "Name": "/eal-api", "Image": "new-image",
            "Config": {"Labels": {module.OWNER: self.activation.owner}}}
        self.assertEqual(self.activation.checked_object("old-candidate-name", {"Image": "new-image"}, "api"), "candidate-id")
        self.activation.engine.inspect.assert_called_once_with("candidate-id", missing=False)
        self.activation.engine.call.assert_not_called()

    def test_foreign_named_container_is_never_adopted_or_deleted(self):
        self.activation.engine = Mock()
        self.activation.engine.inspect.return_value = {"Id": "foreign", "Image": "new-image", "Config": {"Labels": {}}}
        with self.assertRaisesRegex(module.PreparationError, "UNEXPECTED_EXISTING_CONTAINER"):
            self.activation.checked_object("candidate", {"Image": "new-image"}, "api")
        self.activation.engine.call.assert_not_called()


class PackageAndEngineBoundaries(unittest.TestCase):
    def package(self, files):
        code = io.BytesIO()
        with tarfile.open(fileobj=code, mode="w:gz") as archive:
            for name, raw in files:
                entry = tarfile.TarInfo(name); entry.size = len(raw); archive.addfile(entry, io.BytesIO(raw))
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            for name, raw in (("metadata.json", b'{"type":"golang","label":"reviewed"}'), ("code.tar.gz", code.getvalue())):
                entry = tarfile.TarInfo(name); entry.size = len(raw); archive.addfile(entry, io.BytesIO(raw))
        return output.getvalue()

    def test_package_must_contain_the_exact_unique_compiled_public_registry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package.tar.gz"
            path.write_bytes(self.package([("src/actor_registry_policy.go", b"reviewed registry")]))
            module.verify_packaged_registry(path, "reviewed", b"reviewed registry")
            with self.assertRaisesRegex(module.PreparationError, "PACKAGED_REGISTRY_MISMATCH"):
                module.verify_packaged_registry(path, "reviewed", b"different registry")
            path.write_bytes(self.package([("src/actor_registry_policy.go", b"reviewed registry"), ("src/hidden/actor_registry_policy.go", b"other")]))
            with self.assertRaisesRegex(module.PreparationError, "PACKAGE_REGISTRY_NOT_UNIQUE"):
                module.verify_packaged_registry(path, "reviewed", b"reviewed registry")

    def test_remote_docker_endpoint_is_rejected_before_connection(self):
        with self.assertRaisesRegex(module.PreparationError, "LOCAL_DOCKER_UNIX_SOCKET_REQUIRED"):
            module.Engine("tcp://unreviewed.example:2375")

    def test_engine_error_does_not_expose_response_secrets(self):
        engine = module.Engine.__new__(module.Engine); engine.path = "/not-contacted"; engine.prefix = "/v1.45"
        response = Mock(); response.status = 500; response.read.return_value = b'{"message":"PRIVATE-SECRET"}'
        connection = Mock(); connection.getresponse.return_value = response
        with patch.object(module.http.client, "HTTPConnection", return_value=connection), patch.object(module.socket, "socket", return_value=Mock()):
            with self.assertRaises(module.PreparationError) as failure: engine.call("POST", "/containers/create", {"Env": ["PASSWORD=PRIVATE-SECRET"]})
        self.assertEqual(str(failure.exception), "DOCKER_HTTP_500")


if __name__ == "__main__": unittest.main()
