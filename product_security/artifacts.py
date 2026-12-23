"""Local artifact integrity gate; not an OCI release or Sigstore deployment."""
from __future__ import annotations

import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def manifest(artifact: bytes, source_revision: str) -> bytes:
    if not source_revision:
        raise ValueError("Source revision required")
    return json.dumps({"sha256": hashlib.sha256(artifact).hexdigest(),
                       "revision": source_revision,
                       "type": "local-lab-artifact"}, sort_keys=True).encode()


def sign(artifact: bytes, revision: str, key: Ed25519PrivateKey) -> tuple[bytes, bytes]:
    record = manifest(artifact, revision)
    return record, key.sign(record)


def verify(artifact: bytes, revision: str, record: bytes, signature: bytes,
           trusted_key: Ed25519PublicKey) -> bool:
    if record != manifest(artifact, revision):
        return False
    try:
        trusted_key.verify(signature, record)
    except InvalidSignature:
        return False
    return True
