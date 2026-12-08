"""Check an Unwind receipt without trusting Unwind.

    python verify/unwind_verify.py receipt.json [--fingerprint KEY_FINGERPRINT] [--head HEAD_HASH]
    python verify/unwind_verify.py bundle.json  [--fingerprint KEY_FINGERPRINT]   (from get_incident_bundle)

A receipt is what the judge tool get_receipt returns: one signed log entry, every entry after it up to
the head of the log, and the public key. This file is written separately from Unwind and imports
nothing from it (a test enforces that): only the standard library and the `cryptography` package.
It re-derives every hash from the entry's own fields, checks every signature and every link of the
chain, and prints one line per check. Exit code 0 means every check passed.

Pass --fingerprint with a key fingerprint you got some other way (for example from the operator) to
check who signed it. Without it, the check only shows the receipt is consistent and signed by the key
it carries.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

UNSIGNED_FIELDS = ("hash", "sig")


def entry_hash(entry: dict[str, Any]) -> str:
    """SHA-256 of the entry's canonical JSON, without its own hash and signature."""
    body = {k: v for k, v in entry.items() if k not in UNSIGNED_FIELDS}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check(receipt: dict[str, Any], *, fingerprint: str | None = None, head: str | None = None) -> list[tuple[str, bool, str]]:
    """Every check as (name, passed, detail). Never raises on a malformed receipt: that is a failed check."""
    results: list[tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str) -> bool:
        results.append((name, ok, detail))
        return ok

    try:
        key = serialization.load_pem_public_key(str(receipt["public_key"]).encode())
    except Exception as exc:  # noqa: BLE001 - any parse failure is a failed check
        add("public key is readable", False, f"{type(exc).__name__}")
        return results
    if not add("public key is Ed25519", isinstance(key, Ed25519PublicKey), type(key).__name__):
        return results
    assert isinstance(key, Ed25519PublicKey)
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    actual = hashlib.sha256(raw).hexdigest()[:16]
    if fingerprint:
        add("key matches the fingerprint you trust", actual == fingerprint, f"key {actual}, expected {fingerprint}")
    else:
        add("key matches the fingerprint the receipt states", actual == receipt.get("key_fingerprint"),
            f"key {actual} (pass --fingerprint to check who signed it)")

    try:
        entries = [receipt["entry"], *receipt["proof"]]
    except (KeyError, TypeError):
        add("receipt has an entry and a proof", False, "missing fields")
        return results

    bad_hash = [e.get("seq") for e in entries if entry_hash(e) != e.get("hash")]
    add("every entry's hash matches its contents", not bad_hash, f"{len(entries)} entries" if not bad_hash else f"changed: {bad_hash}")

    bad_sig = []
    for e in entries:
        try:
            key.verify(bytes.fromhex(e["sig"]), str(e["hash"]).encode("ascii"))
        except (InvalidSignature, KeyError, ValueError, TypeError):
            bad_sig.append(e.get("seq"))
    add("every entry is signed by the key", not bad_sig, "all signatures valid" if not bad_sig else f"bad: {bad_sig}")

    breaks = [b.get("seq") for a, b in zip(entries, entries[1:], strict=False)
              if b.get("prev_hash") != a.get("hash") or b.get("seq") != (a.get("seq") or 0) + 1]
    add("entries link into one unbroken chain", not breaks, "no gaps" if not breaks else f"break before: {breaks}")

    last = entries[-1]
    add("chain ends at the stated head", last.get("seq") == receipt.get("head_seq") and last.get("hash") == receipt.get("head_hash"),
        f"head #{receipt.get('head_seq')}")
    if head:
        add("head matches the head you trust", last.get("hash") == head, f"{str(last.get('hash'))[:16]}...")
    return results


def witness_signed(checkpoint: dict[str, Any], key: Ed25519PublicKey) -> bool:
    """A witness checkpoint is signed over the hex of its canonical JSON (without the signature)."""
    body = json.dumps({k: v for k, v in checkpoint.items() if k != "sig"}, sort_keys=True, separators=(",", ":")).encode()
    try:
        key.verify(bytes.fromhex(checkpoint["sig"]), body.hex().encode("ascii"))
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False


def check_bundle(bundle: dict[str, Any], *, fingerprint: str | None = None) -> list[tuple[str, bool, str]]:
    """An incident bundle from get_incident_bundle: the receipt checks, then that the incident's own story is in the
    signed log, the repair certificate is the signed one, and the witness countersigned this history."""
    results = check(bundle.get("receipt") or {}, fingerprint=fingerprint)

    def add(name: str, ok: bool, detail: str) -> None:
        results.append((name, ok, detail))

    try:
        chain = {e["seq"]: e for e in [bundle["receipt"]["entry"], *bundle["receipt"]["proof"]]}
    except (KeyError, TypeError):
        add("bundle has a receipt", False, "missing")
        return results
    missing = [s for s in bundle.get("key_entries", []) if s not in chain]
    add("the incident's signals, decisions and undos are in the signed chain", not missing and bool(bundle.get("key_entries")),
        f"{len(bundle.get('key_entries', []))} entries" if not missing else f"missing: {missing}")

    claimed = ((bundle.get("incident") or {}).get("rollback") or {}).get("certificate")
    seq = bundle.get("repair_certificate_seq")
    if claimed is not None or seq is not None:
        signed = (chain.get(seq) or {}).get("meta", {}).get("certificate")
        add("the repair certificate shown is the one in the signed log", signed is not None and signed == claimed,
            f"entry #{seq}")
        if signed is not None:
            add("the repair certificate finds no unexplained change", bool(signed.get("ok")), str(signed.get("says", ""))[:120])

    witness = bundle.get("witness")
    if witness:
        try:
            wkey = serialization.load_pem_public_key(str(witness["public_key"]).encode())
            assert isinstance(wkey, Ed25519PublicKey)
            wfp = hashlib.sha256(wkey.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()[:16]
        except Exception:  # noqa: BLE001
            add("witness key is readable", False, "bad key")
            return results
        points = witness.get("checkpoints") or []
        bad = [c.get("seq") for c in points if c.get("witness_key") != wfp or not witness_signed(c, wkey)]
        add("every witness checkpoint is signed by the witness", not bad and bool(points), f"{len(points)} checkpoints"
            if not bad else f"bad: {bad}")
        conflicts = [c for c in points if "conflict" in c]
        add("the witness recorded no conflict", not conflicts, conflicts[0]["conflict"] if conflicts else "none")
        covered = [c for c in points if "conflict" not in c and c.get("seq") in chain]
        wrong = [c["seq"] for c in covered if chain[c["seq"]].get("hash") != c.get("head_hash")]
        add("the witness countersigned this same history", bool(covered) and not wrong,
            f"{len(covered)} checkpoint(s) inside this receipt match" if covered and not wrong
            else f"differs at {wrong}" if wrong else "no checkpoint falls inside this receipt yet")
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check an Unwind receipt without Unwind's code.")
    parser.add_argument("receipt", type=Path, help="JSON file saved from get_receipt or get_incident_bundle")
    parser.add_argument("--fingerprint", help="key fingerprint you trust, from somewhere other than the receipt")
    parser.add_argument("--head", help="log head hash you trust, for example from get_system_health")
    args = parser.parse_args(argv)
    try:
        receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL  cannot read receipt: {exc}")
        return 1
    if receipt.get("kind") == "unwind-incident-bundle":
        results = check_bundle(receipt, fingerprint=args.fingerprint)
    else:
        results = check(receipt, fingerprint=args.fingerprint, head=args.head)
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}  ({detail})")
    passed = all(ok for _, ok, _ in results)
    print(f"\n{'VALID' if passed else 'INVALID'}: {sum(ok for _, ok, _ in results)} of {len(results)} checks passed")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
