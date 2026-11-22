import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization

from scripts.security.copy_demo_browser_setup import (
    ROUNDS, SetupError, browser_setup_link, decode, encode,
)
from scripts.security.provision_identity import provision
from scripts.security.signed_client import unlock


class CopyDemoBrowserSetupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        home = Path(temporary.name)
        repo = home / "source"
        (repo / "services/fabric/chaincode/receipts-go").mkdir(parents=True)
        self.stage = home / "eal-generate-id-fixture"
        self.enrollment = home / "private"
        self.identity = self.stage / "isolated-demo/identity"
        provision(
            repo,
            [{"actorId": "fixture-signer", "username": "admin1", "role": "Admin",
              "organization": "org-A", "patients": ["synthetic-patient"]}],
            self.enrollment, self.identity,
        )
        self.original = json.loads((self.enrollment / "credentials.json").read_text())[0]
        self.active_password = "Synthetic-rotated-password"
        config = self.identity / "users.json"
        users = json.loads(config.read_text())
        salt = b"fixture-password"
        digest = hashlib.pbkdf2_hmac("sha256", self.active_password.encode(), salt, ROUNDS)
        users["users"][0]["passwordHash"] = f"pbkdf2_sha256${ROUNDS}${encode(salt)}${encode(digest)}"
        config.write_text(json.dumps(users))
        self.original_package = self.enrollment / "fixture-signer.eal-key.json"

    def checkpoint(self, label, password):
        folder = self.enrollment / f"demo-logins-{label}"
        folder.mkdir()
        (folder / "credentials.json").write_text(json.dumps([{**self.original, "password": password}]))

    def test_rotated_password_unlocks_the_same_signer_without_a_prompt(self):
        # A newer checkpoint is rejected if it does not match this demo's copied identity.
        self.checkpoint("02", "Password-from-a-different-run")
        self.checkpoint("01", self.active_password)
        original = self.original_package.read_bytes()
        link = browser_setup_link(self.stage, self.enrollment, "admin1", prompt=lambda _: self.fail("Unexpected prompt"))
        url = urlsplit(link)
        self.assertEqual((url.scheme, url.netloc, url.path, url.query), ("http", "127.0.0.1:3100", "/login", "activate=1"))
        rotated = json.loads(decode(url.fragment.removeprefix("eal-activate=")))
        enrolled = unlock(json.loads(original), self.original["password"])
        unwrapped = unlock(rotated, self.active_password)
        self.assertEqual(
            unwrapped.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
            enrolled.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
        )
        with self.assertRaises(InvalidTag):
            unlock(rotated, self.original["password"])
        self.assertEqual(original, self.original_package.read_bytes())
        self.assertNotIn(self.active_password, link)

    def test_refuses_an_incorrect_password_before_creating_a_link(self):
        with self.assertRaisesRegex(SetupError, "ne correspond pas"):
            browser_setup_link(self.stage, self.enrollment, "admin1", prompt=lambda _: "wrong current password")

    def test_refuses_a_key_from_a_different_enrollment(self):
        self.checkpoint("01", self.active_password)
        package = json.loads(self.original_package.read_text())
        self.original_package.write_text(json.dumps({**package, "actorId": "different-signer"}))
        with self.assertRaisesRegex(SetupError, "cle d'origine ne correspond pas"):
            browser_setup_link(self.stage, self.enrollment, "admin1", prompt=lambda _: self.fail("Unexpected prompt"))


if __name__ == "__main__":
    unittest.main()
