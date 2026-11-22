import copy
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from launch_generate_id_demo import compose_config
from install_presentation_demo import candidate


class PresentationDemoPlanTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.stage = Path(temp.name) / "eal-generate-id-test"
        self.project = "ealgenerate-" + hashlib.sha256(str(self.stage).encode()).hexdigest()[:12]
        tags = {service: f"eal-local-demo/{service}:{self.project}" for service in
                ("api", "ui", "ipfs", "peer", "orderer", "fhir", "fhir-db")}
        self.original = compose_config(self.stage / "isolated-demo", self.stage / "source",
                                       self.stage / "tools", tags, self.project)
        self.revision = "ab" * 20

    def test_updates_only_ui_api_and_demo_gateway_without_changing_storage(self):
        original = copy.deepcopy(self.original)
        plan = candidate(self.original, self.stage, self.project, self.revision)
        self.assertEqual(self.original, original)
        self.assertEqual(plan["volumes"], original["volumes"])
        self.assertEqual(plan["services"]["ui"]["ports"], ["127.0.0.1:3100:3000"])
        self.assertNotIn("ports", plan["services"]["ipfs"])
        self.assertNotIn("ports", plan["services"]["api"])
        self.assertEqual(plan["services"]["api"]["environment"]["EAL_CONTROLLED_CONTENT_ENABLED"], "true")
        for name in ("orderer", "peer", "fhir", "fhir-db"):
            self.assertEqual(plan["services"][name], original["services"][name])
        for name in ("api", "ui", "ipfs"):
            self.assertEqual(plan["services"][name].get("volumes"), original["services"][name].get("volumes"))

    def test_rejects_a_different_runtime(self):
        for change in (
            lambda p: p["services"]["ui"].update(ports=["3000:3000"]),
            lambda p: p["services"]["api"]["environment"].update(FABRIC_CHANNEL="mychannel"),
            lambda p: p["volumes"].update({"api-data": {"external": True}}),
            lambda p: p["services"]["ipfs"].update(network_mode="host"),
        ):
            with self.subTest(change=change):
                wrong = copy.deepcopy(self.original)
                change(wrong)
                with self.assertRaises(RuntimeError):
                    candidate(wrong, self.stage, self.project, self.revision)


if __name__ == "__main__":
    unittest.main()
