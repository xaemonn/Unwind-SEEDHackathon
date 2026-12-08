"""An independent witness for the signed journal.

The journal is hash-chained and signed, so nobody can change history without the gateway's key. But whoever holds
that key (the gateway's host, or an attacker who stole it) could rebuild the whole chain with different history and
sign it again, and it would still verify. The witness closes that gap.

It runs as its own process with its own key and its own storage. Every few seconds it reads the journal head and,
before countersigning it, asks for a receipt proving that the head it signed last time is still an ancestor of the
new one. If history was rewritten, that proof fails and the witness records a signed conflict instead of signing.
Its checkpoints are public: anyone can compare them with the journal at any time.

    python -m unwind.witness --gateway http://127.0.0.1:8700 --dir var/witness --port 8790

Limits: it can only vouch for what existed when it looked (an entry rewritten within one interval of being written
is not covered), and it is only independent if it runs somewhere the gateway's host cannot reach (another machine
or service). In the judge demo it runs as a separate process with a separate key on the same host.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from unwind.control_client import ControlClient
from unwind.journal import JournalSigner, key_fingerprint
from unwind.receipts import verify_receipt

log = logging.getLogger("unwind.witness")


def _body(c: dict[str, Any]) -> bytes:
    return json.dumps({k: v for k, v in c.items() if k != "sig"}, sort_keys=True, separators=(",", ":")).encode()


class Witness:
    def __init__(self, directory: Path | str, *, clock: Any = time.time) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.signer = JournalSigner.load_or_create(self.dir / "witness_key.pem")
        self.fingerprint = key_fingerprint(self.signer.public_key)
        self.path = self.dir / "checkpoints.jsonl"
        self._clock = clock

    def checkpoints(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def _append(self, record: dict[str, Any]) -> dict[str, Any]:
        record = {**record, "ts": round(self._clock(), 3), "witness_key": self.fingerprint}
        record["sig"] = self.signer.sign(_body(record).hex())
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def last(self) -> dict[str, Any] | None:
        signed = [c for c in self.checkpoints() if "conflict" not in c]
        return signed[-1] if signed else None

    def conflicts(self) -> list[dict[str, Any]]:
        return [c for c in self.checkpoints() if "conflict" in c]

    async def observe(self, control: ControlClient) -> dict[str, Any] | None:
        """One look at the journal. Returns the new checkpoint or conflict, or None if nothing changed."""
        if self.conflicts():
            return None  # once history has been rewritten, the witness stops vouching until a person looks
        health = await control.health()
        seq, head = health["journal_head_seq"], health["journal_head_hash"]
        last = self.last()
        if not seq or (last and last["seq"] == seq and last["head_hash"] == head):
            return None
        # Prove the head we signed last is still part of history (or, the first time, prove the head itself).
        receipt = await control.receipt(last["seq"] if last else seq)
        key = serialization.load_pem_public_key(receipt["public_key"].encode())
        assert isinstance(key, Ed25519PublicKey)
        journal_key = key_fingerprint(key)
        if last and journal_key != last["journal_key"]:
            return self._append({"conflict": "the journal is now signed with a different key", "seq": last["seq"],
                                 "expected_key": last["journal_key"], "found_key": journal_key})
        if not verify_receipt(receipt, expected_fingerprint=journal_key):
            return self._append({"conflict": "the journal's proof does not check out", "seq": receipt["entry"]["seq"]})
        if last and receipt["entry"]["hash"] != last["head_hash"]:
            return self._append({"conflict": "history was rewritten: the entry this witness signed has changed",
                                 "seq": last["seq"], "expected_hash": last["head_hash"], "found_hash": receipt["entry"]["hash"]})
        if last and receipt["head_seq"] <= last["seq"]:
            return None
        return self._append({"seq": receipt["head_seq"], "head_hash": receipt["head_hash"], "journal_key": journal_key})

    async def run(self, control: ControlClient, interval: float) -> None:
        while True:
            try:
                made = await self.observe(control)
                if made and "conflict" in made:
                    log.error("witness: %s", made["conflict"])
            except Exception as exc:  # the gateway restarting must not stop the witness
                log.warning("witness: could not read the journal: %s", exc)
            await asyncio.sleep(interval)


def verify_checkpoint(checkpoint: dict[str, Any], public_pem: str) -> bool:
    """Anyone can check a checkpoint was signed by this witness."""
    key = serialization.load_pem_public_key(public_pem.encode())
    if not isinstance(key, Ed25519PublicKey) or key_fingerprint(key) != checkpoint.get("witness_key"):
        return False
    try:
        key.verify(bytes.fromhex(checkpoint["sig"]), _body(checkpoint).hex().encode("ascii"))
        return True
    except (InvalidSignature, ValueError, KeyError):
        return False


def compare(checkpoints: list[dict[str, Any]], hash_at: dict[int, str]) -> dict[str, Any]:
    """Check the journal as it is now against everything the witness signed."""
    signed = [c for c in checkpoints if "conflict" not in c]
    mismatched = [{"seq": c["seq"], "witnessed": c["head_hash"], "journal_now": hash_at.get(c["seq"])}
                  for c in signed if hash_at.get(c["seq"]) != c["head_hash"]]
    return {"checkpoints": len(signed), "conflicts_recorded": [c for c in checkpoints if "conflict" in c],
            "mismatched": mismatched, "latest": signed[-1] if signed else None,
            "ok": bool(signed) and not mismatched and not any("conflict" in c for c in checkpoints)}


def build_app(witness: Witness):  # noqa: ANN201
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse, PlainTextResponse
    from starlette.routing import Route

    async def checkpoints(_: Any) -> JSONResponse:
        return JSONResponse({"witness_key": witness.fingerprint, "checkpoints": witness.checkpoints()})

    async def key(_: Any) -> PlainTextResponse:
        return PlainTextResponse(witness.signer.public_pem().decode())

    return Starlette(routes=[Route("/checkpoints", checkpoints), Route("/key", key)])


async def _serve(a: argparse.Namespace) -> None:
    import uvicorn

    witness = Witness(a.dir)
    token = os.environ.get("BR_WITNESS_TOKEN") or os.environ.get("BR_OPERATOR_TOKEN", "")
    async with ControlClient(a.gateway, token, timeout=10) as control:
        server = uvicorn.Server(uvicorn.Config(build_app(witness), host=a.host, port=a.port, log_level="warning"))
        await asyncio.gather(server.serve(), witness.run(control, a.interval))


def main() -> None:
    p = argparse.ArgumentParser(description="Countersign the Unwind journal head from outside the gateway.")
    p.add_argument("--gateway", required=True)
    p.add_argument("--dir", type=Path, required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8790)
    p.add_argument("--interval", type=float, default=5.0)
    logging.basicConfig(level=logging.INFO)
    asyncio.run(_serve(p.parse_args()))


if __name__ == "__main__":
    main()
