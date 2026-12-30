import argparse
import hashlib
import hmac
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def verify(root, fingerprint):
    public = (root / "release.pub").read_bytes()
    if not hmac.compare_digest(hashlib.sha256(public).hexdigest(), fingerprint.lower()):
        raise ValueError("Unexpected signing key")
    manifest = (root / "release.sha256").read_bytes()
    Ed25519PublicKey.from_public_bytes(public).verify((root / "release.sig").read_bytes(), manifest)
    entries = manifest.decode("utf-8").splitlines()
    for entry in entries:
        digest, name = entry.split("  ", 1)
        file = (root / name).resolve()
        if not file.is_relative_to(root.resolve()) or hashlib.sha256(file.read_bytes()).hexdigest() != digest:
            raise ValueError(f"File check did not pass: {name}")
    return len(entries)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("fingerprint")
    try:
        count = verify(Path(__file__).resolve().parent, parser.parse_args().fingerprint)
    except (InvalidSignature, ValueError, OSError) as exc:
        parser.exit(1, f"Release verification stopped. {exc}\n")
    print(f"Verified signature and {count} listed files.")

