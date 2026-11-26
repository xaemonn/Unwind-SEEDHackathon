"""Per-agent identity. Each agent holds its own key; the gateway stores only SHA-256 hashes."""

from __future__ import annotations

import hashlib
import secrets
import tomllib
from dataclasses import dataclass
from pathlib import Path

from blast_radius import GATEWAY_AGENT, OUT_OF_BAND


@dataclass(frozen=True)
class AgentIdentity:
    id: str
    role: str
    description: str = ""


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def new_key() -> str:
    return "br_" + secrets.token_urlsafe(24)


class AgentRegistry:
    def __init__(self, agents_by_key_hash: dict[str, AgentIdentity]) -> None:
        self._by_hash = agents_by_key_hash
        self._by_id = {agent.id: agent for agent in agents_by_key_hash.values()}

    @classmethod
    def from_toml(cls, path: Path | str) -> AgentRegistry:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        by_hash: dict[str, AgentIdentity] = {}
        for agent_id, raw in data.get("agents", {}).items():
            if agent_id in (GATEWAY_AGENT, OUT_OF_BAND):
                raise ValueError(f"'{agent_id}' is reserved for the gateway's own journal entries")
            key_hash = raw.get("key_sha256", "")
            if len(key_hash) != 64:
                raise ValueError(f"agents.{agent_id}.key_sha256 must be a 64-character SHA-256 hex digest")
            if key_hash in by_hash:
                raise ValueError(f"agents.{agent_id} shares a key with agents.{by_hash[key_hash].id}")
            by_hash[key_hash] = AgentIdentity(agent_id, raw.get("role", ""), raw.get("description", ""))
        return cls(by_hash)

    def authenticate(self, authorization: str | None) -> AgentIdentity | None:
        """Resolve an ``Authorization: Bearer <key>`` header to an agent, or None."""
        if not authorization:
            return None
        scheme, _, key = authorization.partition(" ")
        if scheme.lower() != "bearer" or not key.strip():
            return None
        # Looking up a hash of the presented key: timing reveals nothing useful about stored keys.
        return self._by_hash.get(hash_key(key.strip()))

    def get(self, agent_id: str) -> AgentIdentity | None:
        return self._by_id.get(agent_id)

    def all(self) -> list[AgentIdentity]:
        return sorted(self._by_id.values(), key=lambda a: a.id)
