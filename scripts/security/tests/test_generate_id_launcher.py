from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import json
import unittest

from scripts.security import launch_generate_id_demo as demo
from scripts.security.prepare_demo_patient_pool import ROSTER, prepare


class FabricLifecycleFixture:
    """Model only the channel, package and definition owned by the demo."""
    package_id = "eal_demo_fixture:" + "0" * 64

    def __init__(self):
        self.channel = False
        self.peer_joined = False
        self.installed = False
        self.approved = False
        self.committed = False
        self.writes = []

    def run(self, step, args, **options):
        if "mychannel" in args or "eal-api" in args or not str(args[3]).startswith("ealgenerate-"):
            raise AssertionError(f"Lifecycle command is not isolated: {args}")
        success, output = True, ""
        if step == "orderer-channel-list":
            output = "Status: 200\n" + json.dumps({
                "systemChannel": None,
                "channels": [{"name": "ealgenerate"}] if self.channel else None,
            }, indent=2)
        elif step == "demo-peer-channel-info":
            success = self.peer_joined
        elif step == "query-demo-package":
            output = json.dumps({"installed_chaincodes": [{"package_id": self.package_id}] if self.installed else []})
        elif step in {"query-demo-definition", "verify-demo-definition"}:
            success = self.committed
            output = '{"sequence":1,"version":"1.0-demo"}'
        elif step == "query-demo-chaincode-on-peer":
            success = self.committed
        elif step != "demo-peer-channel-list":
            self.writes.append(step)
            if step == "join-demo-orderer":
                self.channel = True
            elif step == "join-demo-peer":
                assert self.channel
                self.peer_joined = True
            elif step == "install-demo-package":
                assert self.peer_joined
                self.installed = True
            elif step == "approve-demo-definition":
                assert self.installed and args[args.index("--package-id") + 1] == self.package_id
                self.approved = True
            elif step == "commit-demo-definition":
                assert self.approved
                self.committed = True
            else:
                raise AssertionError(f"Unexpected step {step}")
        if not success and options.get("check", True):
            raise AssertionError(f"Unexpected failed step {step}")
        return CompletedProcess(args, 0 if success else 1, output, "")


class GenerateIDLauncherTests(unittest.TestCase):
    def test_osnadmin_requires_a_successful_channel_list_response(self):
        def parse(payload, returncode=0):
            return demo.orderer_channel_names(CompletedProcess([], returncode, payload, ""))
        self.assertEqual(parse('Status: 200\n{"systemChannel":null,"channels":null}'), set())
        self.assertEqual(parse('Status: 200\n{"channels":[]}'), set())
        self.assertEqual(parse('Status: 200\n{"channels":[{"name":"ealgenerate"}]}'), {"ealgenerate"})
        for payload in (
            'Status: 403\n{"channels":null}',
            'Status: 200\n{"error":"unavailable"}',
            'Status: 200\n{"channels":[null]}',
            'Status: 200\n{"channels":"null"}',
            'Status: 200\ninvalid json',
        ):
            with self.subTest(payload=payload):
                self.assertIsNone(parse(payload))
        self.assertIsNone(parse('Status: 200\n{"channels":null}', returncode=1))

    def test_compose_only_exposes_new_loopback_ports(self):
        tags = {name: f"eal-local-demo/{name}:fixture" for name in (*demo.UPSTREAM, "api", "ui")}
        cfg = demo.compose_config(Path("/stage/isolated-demo"), Path("/stage/source"),
                                  Path("/tools"), tags, "ealgenerate-fixture")
        services = cfg["services"]
        self.assertFalse(any(s.get("container_name") or s.get("network_mode") == "host" for s in services.values()))
        self.assertEqual([(name, s["ports"]) for name, s in services.items() if "ports" in s], [
            ("ipfs", ["127.0.0.1:8181:8080"]), ("ui", ["127.0.0.1:3100:3000"]),
        ])
        self.assertNotIn("networks", cfg)  # use the Compose project's own network
        self.assertEqual(services["api"]["environment"]["FABRIC_CHANNEL"], "ealgenerate")
        self.assertEqual(services["api"]["environment"]["EAL_DEMO_PATIENTS_ENABLED"], "true")
        self.assertIn("api-data:/app/data", services["api"]["volumes"])
        self.assertNotIn("docker.sock", " ".join(services["api"]["volumes"]))
        self.assertNotIn("docker.sock", " ".join(services["ui"].get("volumes", [])))
        self.assertIn("/stage/isolated-demo/artifacts:/demo-artifacts:ro", services["orderer"]["volumes"])

    def test_pool_must_preserve_original_actors_and_match_go_enrollment(self):
        with TemporaryDirectory() as tmp:
            stage = Path(tmp)
            source = stage / "actors-current.json"
            source.write_text(json.dumps({
                "schema": "EAL_ACTOR_REGISTRY_V1", "actors": [
                    {"actorId": name, "organization": org, "role": role, "publicKeySPKI": "fixture",
                     "patients": ["eal-v2-0123456789abcdef"], "enabled": True}
                    for name, (role, org) in ROSTER.items()
                ]
            }))
            expected = prepare(source, stage / "pool", 24)
            self.assertEqual(demo.pool_digest(stage), (expected, 24))
            policy = stage / "pool/actor_registry_policy.go"
            policy.write_text(policy.read_text().replace("org-A", "org-B", 1))
            with self.assertRaisesRegex(demo.DemoError, "POOL_GO_POLICY_MISMATCH"):
                demo.pool_digest(stage)

    def test_resuming_the_demo_does_not_submit_lifecycle_writes_again(self):
        compose = ["docker", "compose", "--project-name", "ealgenerate-fixture", "--file", "/stage/compose.json"]
        fixture = FabricLifecycleFixture()
        demo.activate_fabric(compose, fixture, fixture.package_id)
        self.assertEqual(fixture.writes, ["join-demo-orderer", "join-demo-peer", "install-demo-package",
                                         "approve-demo-definition", "commit-demo-definition"])
        fixture.writes.clear()
        demo.activate_fabric(compose, fixture, fixture.package_id)
        self.assertEqual(fixture.writes, [])
