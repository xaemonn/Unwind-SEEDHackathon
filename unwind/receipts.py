"""Offline verification of a signed entry and its continuation to a journal checkpoint."""
from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from unwind.journal import Entry, compute_hash, key_fingerprint


def verify_receipt(receipt: dict[str, Any], *, expected_fingerprint: str, expected_head: str | None = None) -> bool:
    try:
        key = serialization.load_pem_public_key(receipt["public_key"].encode())
        if not isinstance(key, Ed25519PublicKey) or key_fingerprint(key) != expected_fingerprint:
            return False
        entries = [Entry(**raw) for raw in [receipt["entry"], *receipt["proof"]]]
        previous = None
        for entry in entries:
            if compute_hash(entry.body()) != entry.hash:
                return False
            key.verify(bytes.fromhex(entry.sig), entry.hash.encode("ascii"))
            if previous is not None and (entry.prev_hash != previous.hash or entry.seq != previous.seq + 1):
                return False
            previous = entry
        return (previous.seq == receipt["head_seq"] and previous.hash == receipt["head_hash"]
                and (expected_head is None or previous.hash == expected_head))
    except Exception:
        return False
