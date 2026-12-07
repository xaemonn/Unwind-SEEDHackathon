"""Append-only, hash-chained, Ed25519-signed journal of every action that passes the gateway.

Tamper evidence comes from two layers:
  * each entry's hash covers its content and the previous entry's hash, so editing any row
    breaks the chain from that row on;
  * each hash is signed with the gateway's private key, so an attacker who recomputes the
    hashes after an edit still fails verification against the published public key.
Deleting entries from the *end* is not visible from the chain alone; anchoring the head hash
somewhere else (e.g. in every incident report) closes that gap.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS_HASH = "0" * 64

# Entry kinds.
KIND_INTENT = "intent"        # written BEFORE a state-changing call is forwarded (holds the before-image)
KIND_TOOL_CALL = "tool_call"  # the outcome of an agent's call
KIND_UNDO = "undo"            # a call the gateway made to reverse an earlier entry
KIND_CONTROL = "control"      # gateway decisions: rollback started, conflict escalated, ...
KIND_LLM = "llm"              # a model call made through the gateway: the prompt and the reply


def canonical_json(value: Any) -> str:
    """Deterministic JSON: the same value always hashes the same way."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


@dataclass(frozen=True, slots=True)
class Entry:
    seq: int
    ts: float
    agent: str
    kind: str
    tool: str | None
    effect: str | None
    resource: str | None
    args: dict[str, Any]
    before: dict[str, Any] | None
    after: dict[str, Any] | None
    result: Any
    is_error: bool
    reads: list[list[Any]]  # [[resource, version_seq], ...] the exact record versions this call saw
    meta: dict[str, Any]
    prev_hash: str
    hash: str
    sig: str

    def body(self) -> dict[str, Any]:
        """Everything the hash covers (all fields except the hash and signature)."""
        data = asdict(self)
        del data["hash"], data["sig"]
        return data

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


class JournalSigner:
    """Holds the gateway's Ed25519 key. The public key is written next to it for third parties."""

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._key = private_key

    @classmethod
    def load_or_create(cls, path: Path | str) -> JournalSigner:
        path = Path(path)
        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError(f"{path} is not an Ed25519 private key")
            signer = cls(key)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            signer = cls(Ed25519PrivateKey.generate())
            path.write_bytes(
                signer._key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                )
            )
        public_path(path).write_bytes(signer.public_pem())
        return signer

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._key.public_key()

    def public_pem(self) -> bytes:
        return self.public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(self, digest_hex: str) -> str:
        return self._key.sign(digest_hex.encode("ascii")).hex()


def public_path(private_key_path: Path) -> Path:
    return private_key_path.with_name(private_key_path.stem + ".pub.pem")


def key_fingerprint(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def load_public_key(path: Path | str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{path} is not an Ed25519 public key")
    return key


_SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    seq       INTEGER PRIMARY KEY,
    ts        REAL    NOT NULL,
    agent     TEXT    NOT NULL,
    kind      TEXT    NOT NULL,
    tool      TEXT,
    effect    TEXT,
    resource  TEXT,
    args      TEXT    NOT NULL,
    before    TEXT,
    after     TEXT,
    result    TEXT,
    is_error  INTEGER NOT NULL,
    reads     TEXT    NOT NULL,
    meta      TEXT    NOT NULL,
    prev_hash TEXT    NOT NULL,
    hash      TEXT    NOT NULL,
    sig       TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS entries_agent ON entries(agent, seq);
CREATE INDEX IF NOT EXISTS entries_resource ON entries(resource, seq);
"""

_JSON_COLUMNS = ("args", "before", "after", "result", "reads", "meta")


def _row_to_entry(row: sqlite3.Row) -> Entry:
    data = dict(row)
    for column in _JSON_COLUMNS:
        data[column] = json.loads(data[column]) if data[column] is not None else None
    data["is_error"] = bool(data["is_error"])
    return Entry(**data)


class Journal:
    """SQLite-backed journal. Appends are serialised so the chain has exactly one head."""

    def __init__(self, path: Path | str, signer: JournalSigner, *, clock: Callable[[], float] = time.time) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._signer = signer
        self._clock = clock
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = FULL")  # a receipt must survive a crash
        self._conn.executescript(_SCHEMA)
        last = self._conn.execute("SELECT seq, hash FROM entries ORDER BY seq DESC LIMIT 1").fetchone()
        self._head: tuple[int, str] = (last["seq"], last["hash"]) if last else (0, GENESIS_HASH)

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._signer.public_key

    def head(self) -> tuple[int, str]:
        return self._head

    def receipt(self, seq: int) -> dict[str, Any]:
        with self._lock:
            entries = self.entries(since_seq=seq)
            if not entries or entries[0].seq != seq:
                raise ValueError(f"journal entry {seq} does not exist")
            head_seq, head_hash = self.head()
            return {"entry": entries[0].to_dict(), "proof": [e.to_dict() for e in entries[1:]],
                    "head_seq": head_seq, "head_hash": head_hash,
                    "public_key": self._signer.public_pem().decode(), "key_fingerprint": key_fingerprint(self.public_key)}

    def append(
        self,
        *,
        agent: str,
        kind: str,
        tool: str | None = None,
        effect: str | None = None,
        resource: str | None = None,
        args: dict[str, Any] | None = None,
        before: dict[str, Any] | None = None,
        after: dict[str, Any] | None = None,
        result: Any = None,
        is_error: bool = False,
        reads: Iterable[Iterable[Any]] = (),
        meta: dict[str, Any] | None = None,
    ) -> Entry:
        with self._lock:
            prev_seq, prev_hash = self._head
            body: dict[str, Any] = {
                "seq": prev_seq + 1,
                "ts": round(self._clock(), 6),
                "agent": agent,
                "kind": kind,
                "tool": tool,
                "effect": effect,
                "resource": resource,
                "args": args or {},
                "before": before,
                "after": after,
                "result": result,
                "is_error": bool(is_error),
                "reads": [list(pair) for pair in reads],
                "meta": meta or {},
                "prev_hash": prev_hash,
            }
            # Round-trip through canonical JSON so what we hash is exactly what we store and reload.
            body = json.loads(canonical_json(body))
            digest = compute_hash(body)
            entry = Entry(**body, hash=digest, sig=self._signer.sign(digest))
            row = entry.to_dict()
            for column in _JSON_COLUMNS:
                row[column] = None if row[column] is None else canonical_json(row[column])
            row["is_error"] = int(entry.is_error)
            columns = ", ".join(row)
            placeholders = ", ".join(f":{name}" for name in row)
            self._conn.execute(f"INSERT INTO entries ({columns}) VALUES ({placeholders})", row)  # noqa: S608
            self._head = (entry.seq, entry.hash)
            return entry

    def get(self, seq: int) -> Entry | None:
        row = self._conn.execute("SELECT * FROM entries WHERE seq = ?", (seq,)).fetchone()
        return _row_to_entry(row) if row else None

    def entries(
        self,
        *,
        agent: str | None = None,
        resource: str | None = None,
        kinds: Iterable[str] | None = None,
        since_seq: int = 1,
        limit: int | None = None,
    ) -> list[Entry]:
        clauses, params = ["seq >= ?"], [since_seq]
        if agent is not None:
            clauses.append("agent = ?")
            params.append(agent)
        if resource is not None:
            clauses.append("resource = ?")
            params.append(resource)
        if kinds is not None:
            kinds = list(kinds)
            clauses.append(f"kind IN ({', '.join('?' * len(kinds))})")
            params.extend(kinds)
        sql = f"SELECT * FROM entries WHERE {' AND '.join(clauses)} ORDER BY seq"  # noqa: S608
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        return [_row_to_entry(row) for row in self._conn.execute(sql, params)]

    def backup(self, path: Path | str) -> None:
        """A consistent copy of the whole journal while it is in use."""
        target = sqlite3.connect(str(path))
        try:
            self._conn.backup(target)
            target.execute("PRAGMA journal_mode = DELETE")
        finally:
            target.close()

    def count(self) -> int:
        return int(self._conn.execute("SELECT COALESCE(MAX(seq), 0) FROM entries").fetchone()[0])

    def close(self) -> None:
        self._conn.close()


@dataclass
class VerifyReport:
    ok: bool
    entries: int
    head_seq: int
    head_hash: str
    problems: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verify_journal(path: Path | str, public_key: Ed25519PublicKey, *, max_problems: int = 20) -> VerifyReport:
    """Recompute every hash, check the chain links and every signature.

    Works offline from the database file and the public key alone, so anyone can audit it.
    """
    path = Path(path)
    if not path.exists():  # sqlite3.connect would silently create an empty database
        raise FileNotFoundError(f"journal not found: {path}")
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    problems: list[str] = []
    prev_hash, expected_seq, count = GENESIS_HASH, 1, 0
    try:
        for row in conn.execute("SELECT * FROM entries ORDER BY seq"):
            entry = _row_to_entry(row)
            count += 1
            if entry.seq != expected_seq:
                problems.append(f"seq {entry.seq}: expected seq {expected_seq} (entries missing)")
            if entry.prev_hash != prev_hash:
                problems.append(f"seq {entry.seq}: prev_hash does not match the previous entry")
            if compute_hash(entry.body()) != entry.hash:
                problems.append(f"seq {entry.seq}: content does not match its hash (edited)")
            try:
                public_key.verify(bytes.fromhex(entry.sig), entry.hash.encode("ascii"))
            except (InvalidSignature, ValueError):
                problems.append(f"seq {entry.seq}: signature invalid")
            prev_hash, expected_seq = entry.hash, entry.seq + 1
            if len(problems) >= max_problems:
                break
    finally:
        conn.close()
    return VerifyReport(ok=not problems, entries=count, head_seq=expected_seq - 1, head_hash=prev_hash, problems=problems)
