from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, patch
from uuid import uuid4

from fastapi.testclient import TestClient

from app.core.auth import create_access_token
from app.core.config import settings
from app.main import app
from app.services.demo_patients import allocate
from scripts.security.prepare_demo_patient_pool import ROSTER, prepare

PATIENT = "eal-v2-1234567890abcdef"


class DemoPatientTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.root = Path(folder)
        self.original = self.root / "original.json"
        self.output = self.root / "demo"
        self.original.write_text(json.dumps({
            "schema": "EAL_ACTOR_REGISTRY_V1",
            "actors": [
                {"actorId": name, "role": role, "organization": org, "publicKeySPKI": "fixture",
                 "patients": [PATIENT], "enabled": True}
                for name, (role, org) in ROSTER.items()
            ],
        }))
        self.digest = prepare(self.original, self.output, 4)
        actor_registry = self.output / "actors.json"
        self.patient_ids = set(json.loads(actor_registry.read_bytes())["actors"][0]["patients"]) - {PATIENT}
        rows = [
            {"username": name, "actorId": name, "role": role, "enabled": True}
            for name, (role, _) in ROSTER.items()
        ]
        users = self.root / "users.json"
        users.write_text(json.dumps({"users": rows}))
        self.enterContext(patch.multiple(
            settings, EAL_AUTH_SECRET="isolated-fixture-secret-" * 2, EAL_AUTH_USERS_PATH=str(users),
            EAL_ACTOR_REGISTRY_PATH=str(actor_registry), EAL_DEMO_PATIENTS_ENABLED=True,
            EAL_DEMO_PATIENTS_DB=str(self.root / "demo.sqlite3"),
        ))
        self.headers = {
            row["username"]: {"Authorization": "Bearer " + create_access_token({
                "username": row["username"], "authVersion": sha256(json.dumps(row, sort_keys=True).encode()).hexdigest(),
            })}
            for row in rows
        }
        self.client = self.enterContext(TestClient(app))
        self.fabric = self.enterContext(patch("app.clients.fabric.fabric_client.query", return_value=self.digest))

    def generate(self, name="clinician1", request_id=None):
        return self.client.post("/demo-patients/generate", headers=self.headers[name],
                                json={"requestId": request_id or str(uuid4())})

    def scope(self, name):
        response = self.client.get("/auth/me", headers=self.headers[name])
        self.assertEqual(response.status_code, 200)
        return set(response.json()["user"]["patients"])

    def test_patient_becomes_publishable_and_visible_to_enrolled_accounts(self):
        self.assertEqual(self.scope("auditor1"), {PATIENT})
        patient = min(self.patient_ids)
        publication = {
            "patientPseudoId": patient, "organizationId": "org-A", "purpose": "treatment",
            "observationCode": "59408-5", "observationSystem": "http://loinc.org",
            "observationDisplay": "Oxygen saturation in Arterial blood by Pulse oximetry",
            "effectiveDateTime": "2026-11-21T15:00:00Z", "submitToFhir": False,
            "valueQuantity": {"value": 98, "unit": "%", "code": "%", "system": "http://unitsofmeasure.org"},
        }
        headers = self.headers["clinician1"]
        response = self.client.post("/publish-event", headers=headers, json=publication)
        self.assertEqual(response.status_code, 403)
        request_id = str(uuid4())
        response = self.generate(request_id=request_id)
        self.assertEqual(response.status_code, 200, response.text)
        expected = {"patientPseudoId": patient, "organizationId": "org-A"}
        self.assertEqual(response.json(), expected)
        self.assertEqual(self.generate(request_id=request_id).json(), expected)
        for account in ("consent1", "requester1", "requester2", "auditor1"):
            self.assertEqual(self.scope(account), {PATIENT, patient})
        self.fabric.assert_called_with("GetActorRegistryDigest", [])
        with (
            patch("app.routers.publish.validate_bundle", new_callable=AsyncMock, return_value={"issue": []}),
            patch("app.routers.publish.add_json", new_callable=AsyncMock, return_value={"Hash": "fixture-cid"}),
            patch("app.routers.publish.write_bundle_anchor", return_value={"id": "fixture-receipt"}) as write,
        ):
            self.assertEqual(
                self.client.post("/publish-event", headers=headers, json={**publication, "organizationId": "org-B"}).status_code,
                403,
            )
            write.assert_not_called()
            response = self.client.post("/publish-event", headers=headers, json=publication)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(write.call_args.kwargs["patient_pseudo_id"], patient)
            self.assertEqual(response.json()["receipt"]["id"], "fixture-receipt")

    def test_outside_roles_and_disabled_feature_do_not_allocate(self):
        for role in ("auditor1", "requester1", "requester2", "consent1"):
            self.assertEqual(self.generate(role).status_code, 403)
        with patch.object(settings, "EAL_DEMO_PATIENTS_ENABLED", False):
            self.assertEqual(self.generate("admin1").status_code, 403)
        self.fabric.assert_not_called()
        self.assertFalse(Path(settings.EAL_DEMO_PATIENTS_DB).exists())

    def test_fabric_registry_mismatch_fails_before_reserving(self):
        self.fabric.return_value = "0" * 64
        self.assertEqual(self.generate("admin1").status_code, 503)
        self.assertEqual(self.scope("admin1"), {PATIENT})
        self.assertFalse(Path(settings.EAL_DEMO_PATIENTS_DB).exists())

    def test_concurrent_requests_cannot_pick_same_patient_and_pool_can_run_out(self):
        requests = [str(uuid4()) for _ in self.patient_ids]
        with ThreadPoolExecutor(max_workers=len(requests)) as pool:
            results = list(pool.map(lambda rid: allocate("clinician1", rid, self.patient_ids), requests))
        self.assertEqual(set(results), self.patient_ids)
        self.assertEqual(allocate("clinician1", requests[0], self.patient_ids), results[0])
        self.assertEqual(self.generate("admin1").status_code, 409)

    def test_generated_public_registry_and_go_file_match_and_source_is_unchanged(self):
        original = json.loads(self.original.read_bytes())
        self.assertTrue(all(actor["patients"] == [PATIENT] for actor in original["actors"]))
        raw = (self.output / "actors.json").read_bytes()
        go_file = (self.output / "actor_registry_policy.go").read_text()
        self.assertEqual(json.loads(go_file.split("const trustedActorsJSON = ", 1)[1]).encode(), raw)
        self.assertEqual(sha256(raw).hexdigest(), self.digest)
        with self.assertRaises(FileExistsError):
            prepare(self.original, self.output, 3)
