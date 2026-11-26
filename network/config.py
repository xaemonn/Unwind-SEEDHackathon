"""Network configuration: roles, models and agent keys."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_ROLES = Path(__file__).with_name("roles.toml")


@dataclass(frozen=True)
class Role:
    name: str
    agent_id: str
    model: str
    summary: str
    instructions: str
    tools: tuple[str, ...]


@dataclass(frozen=True)
class NetworkConfig:
    gateway: str
    roles: dict[str, Role]
    lead_agent: str
    lead_model: str
    max_steps: int

    @classmethod
    def load(cls, gateway: str, path: Path | str = DEFAULT_ROLES) -> NetworkConfig:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        roles = {}
        for name, r in data.get("roles", {}).items():
            for key in ("agent", "model", "summary", "tools"):
                if key not in r:
                    raise ValueError(f"roles.{name} needs '{key}'")
            roles[name] = Role(name, r["agent"], r["model"], r["summary"], r.get("instructions", ""), tuple(r["tools"]))
        n = data.get("network", {})
        return cls(gateway.rstrip("/"), roles, n.get("lead_agent", "lead-agent"), n.get("lead_model", "smart"),
                   int(n.get("max_steps", 8)))

    @staticmethod
    def key_for(agent_id: str) -> str:
        """BR_AGENT_KEY_<AGENT_ID> if set (real deployments), else the local demo key."""
        return os.environ.get("BR_AGENT_KEY_" + agent_id.upper().replace("-", "_")) or f"br-dev-{agent_id}"
