"""Make a local, encrypted device activation link for an already enrolled actor."""

from argparse import ArgumentParser
from base64 import urlsafe_b64encode
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit


def activation_url(origin: str, raw: str) -> str:
    url = urlsplit(origin)
    safe_scheme = url.scheme == "https" or (url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"})
    if not safe_scheme or not url.hostname or url.username or url.password or url.path not in ("", "/") or url.query or url.fragment:
        raise ValueError("Use an HTTPS origin, or an HTTP loopback origin for the demo")
    pack = json.loads(raw)
    fields = {"schema", "actorId", "publicKeySPKI", "iterations", "salt", "iv", "ciphertext"}
    if not isinstance(pack, dict) or set(pack) != fields or pack["schema"] != "EAL_CLIENT_KEY_V1" or pack["iterations"] != 600000:
        raise ValueError("Expected an encrypted .eal-key.json package")
    if not all(isinstance(pack[key], str) and re.fullmatch(r"[A-Za-z0-9_-]+", pack[key])
               for key in ("salt", "iv", "ciphertext", "publicKeySPKI")) or not isinstance(pack["actorId"], str):
        raise ValueError("Invalid encrypted signing package")
    fragment = urlsafe_b64encode(json.dumps(pack, separators=(",", ":")).encode()).decode().rstrip("=")
    if len(fragment) >= 65536:
        raise ValueError("Activation package is too large")
    return origin.rstrip("/") + "/login?activate=1#eal-activate=" + fragment


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="For example, http://127.0.0.1:3100")
    parser.add_argument("--key", required=True, type=Path, help="Encrypted actor key package")
    parser.add_argument("--output", required=True, type=Path, help="New private file for the activation link")
    args = parser.parse_args()
    try:
        if args.key.stat().st_size > 65536:
            raise ValueError("Activation package is too large")
        link = activation_url(args.origin, args.key.read_text(encoding="utf-8"))
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(link)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Activation link could not be created: {error}\n")
    print("Activation link saved to", args.output)


if __name__ == "__main__":
    main()
