"""Copy a setup link for the loopback demo, protected by the current login password."""

import argparse
import base64
import getpass
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ROUNDS = 600_000
ORIGIN = "http://127.0.0.1:3100"
PACKAGE_FIELDS = {"schema", "actorId", "publicKeySPKI", "iterations", "salt", "iv", "ciphertext"}


class SetupError(Exception):
    pass


def encode(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def select(rows, **identity):
    found = [row for row in rows if all(row.get(key) == value for key, value in identity.items())]
    if len(found) != 1:
        raise SetupError("Compte introuvable ou ambigu dans les fichiers du demo.")
    return found[0]


def password_matches(password, encoded):
    try:
        algorithm, rounds, salt, expected = encoded.split("$")
        if algorithm != "pbkdf2_sha256" or not ROUNDS <= int(rounds) <= 2_000_000:
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), decode(salt), int(rounds))
        return hmac.compare_digest(digest, decode(expected))
    except (AttributeError, TypeError, ValueError):
        return False


def rewrap(package, original, current, actor):
    if (
        set(package) != PACKAGE_FIELDS
        or package["schema"] != "EAL_CLIENT_KEY_V1"
        or package["iterations"] != ROUNDS
        or package["actorId"] != actor["actorId"]
        or package["publicKeySPKI"] != actor["publicKeySPKI"]
    ):
        raise SetupError("La cle d'origine ne correspond pas au compte de ce demo.")
    aad = actor["actorId"].encode()
    key = hashlib.pbkdf2_hmac("sha256", original.encode(), decode(package["salt"]), ROUNDS)
    private_bytes = AESGCM(key).decrypt(decode(package["iv"]), decode(package["ciphertext"]), aad)
    private = serialization.load_der_private_key(private_bytes, password=None)
    if not isinstance(private, ec.EllipticCurvePrivateKey) or not isinstance(private.curve, ec.SECP256R1):
        raise SetupError("Format de cle inattendu.")
    public = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if encode(public) != actor["publicKeySPKI"]:
        raise SetupError("La cle de signature ne correspond pas au compte de ce demo.")
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
    next_key = hashlib.pbkdf2_hmac("sha256", current.encode(), salt, ROUNDS)
    return {
        **package, "salt": encode(salt), "iv": encode(iv),
        "ciphertext": encode(AESGCM(next_key).encrypt(iv, private_bytes, aad)),
    }


def current_password(enrollment, original, user, prompt):
    identity = {"username": user["username"], "actorId": user["actorId"]}
    for folder in sorted(enrollment.glob("demo-logins-*"), reverse=True):
        checkpoint = folder / "credentials.json"
        if not checkpoint.is_file():
            continue
        try:
            candidate = select(read_json(checkpoint), **identity)["password"]
        except (OSError, ValueError, TypeError, AttributeError, KeyError, SetupError):
            continue
        if password_matches(candidate, user["passwordHash"]):
            return candidate
    if password_matches(original, user["passwordHash"]):
        return original
    current = prompt(f"Mot de passe actuel de {user['username']} (saisie invisible): ")
    if not password_matches(current, user["passwordHash"]):
        raise SetupError("Ce mot de passe ne correspond pas au compte actif sur le demo 3100.")
    return current


def browser_setup_link(stage, enrollment, account, prompt=getpass.getpass):
    stage = stage.resolve(strict=True)
    if not stage.name.startswith("eal-generate-id-"):
        raise SetupError("Le dossier du demo 3100 est requis.")
    runtime = stage / "isolated-demo"
    identity = runtime / "identity"
    user = select(read_json(identity / "users.json")["users"], username=account, enabled=True)
    if user["role"] not in {"Admin", "ConsentManager", "Requester"}:
        raise SetupError("Ce compte ne necessite pas d'activation pour signer.")
    actor_id = user["actorId"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", actor_id):
        raise SetupError("Identifiant de compte inattendu.")
    actor = select(read_json(identity / "actors.json")["actors"], actorId=actor_id, enabled=True, role=user["role"])
    original = select(read_json(enrollment / "credentials.json"), username=account, actorId=actor_id)["password"]
    package = read_json(enrollment / (actor_id + ".eal-key.json"))
    current = current_password(enrollment, original, user, prompt)
    encrypted = rewrap(package, original, current, actor)
    fragment = encode(json.dumps(encrypted, separators=(",", ":")).encode())
    if len(fragment) >= 65_536:
        raise SetupError("Le lien de configuration est trop long.")
    return ORIGIN + "/login?activate=1#eal-activate=" + fragment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, required=True, help="Existing local demo stage")
    parser.add_argument("--enrollment", type=Path, required=True, help="Original private enrollment folder")
    parser.add_argument("--account", default="admin1", help="Existing demo account to set up")
    args = parser.parse_args()
    try:
        link = browser_setup_link(args.stage, args.enrollment, args.account)
        subprocess.run(["clip.exe"], input=link.encode("ascii"), check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except InvalidTag:
        raise SystemExit("ERREUR: Mot de passe d'origine ou cle de signature incompatible.") from None
    except SetupError as error:
        raise SystemExit(f"ERREUR: {error}") from None
    except subprocess.SubprocessError:
        raise SystemExit("ERREUR: Impossible de copier le lien dans le presse-papiers Windows.") from None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, EOFError):
        raise SystemExit("ERREUR: Fichiers du demo ou presse-papiers Windows indisponibles.") from None
    print("LIEN_COPIE: Colle-le dans la barre d'adresse de Chrome.")


if __name__ == "__main__":
    main()
