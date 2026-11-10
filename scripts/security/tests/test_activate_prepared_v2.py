"""Operator correctness boundaries. Docker/Fabric calls here are simulated."""
import copy
import io
import json
from pathlib import Path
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
