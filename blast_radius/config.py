"""Gateway settings: defaults, overridden by BR_* environment variables, then by CLI flags."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 8700
    upstream_url: str = "http://127.0.0.1:8701/mcp"
    var_dir: Path = Path("var")
    manifests_path: Path = Path("config/manifests.toml")
    agents_path: Path = Path("config/agents.toml")
    policy_path: Path = Path("config/policy.toml")
    llm_path: Path = Path("config/llm.toml")
    operator_token: str | None = None  # control API is disabled (fail closed) until this is set
    upstream_token: str | None = None  # the protected system's API key; only the gateway holds it
    org: dict[str, str] | None = None  # CERT-In point of contact (config/org.toml); placeholders if absent
    guard: bool = True  # detection and containment; off = v0 behaviour (receipts and manual rollback only)

    @property
    def journal_path(self) -> Path:
        return self.var_dir / "journal.db"

    @property
    def signing_key_path(self) -> Path:
        return self.var_dir / "journal_signing_key.pem"

    @classmethod
    def load(cls, **overrides: Any) -> Settings:
        env = os.environ
        values: dict[str, Any] = {
            "host": env.get("BR_HOST", cls.host),
            "port": int(env.get("BR_PORT", cls.port)),
            "upstream_url": env.get("BR_UPSTREAM_URL", cls.upstream_url),
            "var_dir": Path(env.get("BR_VAR_DIR", str(cls.var_dir))),
            "manifests_path": Path(env.get("BR_MANIFESTS", str(cls.manifests_path))),
            "agents_path": Path(env.get("BR_AGENTS", str(cls.agents_path))),
            "policy_path": Path(env.get("BR_POLICY", str(cls.policy_path))),
            "llm_path": Path(env.get("BR_LLM", str(cls.llm_path))),
            "operator_token": env.get("BR_OPERATOR_TOKEN") or None,
            "upstream_token": env.get("BR_UPSTREAM_TOKEN") or None,
            "guard": env.get("BR_GUARD", "on").lower() not in ("0", "off", "false", "no"),
        }
        values.update({key: value for key, value in overrides.items() if value is not None})
        org_path = Path(env.get("BR_ORG", "config/org.toml"))
        if values.get("org") is None and org_path.is_file():
            import tomllib
            with open(org_path, "rb") as fh:
                values["org"] = {str(k): str(v) for k, v in tomllib.load(fh).get("contact", {}).items()}
        return cls(**values)
