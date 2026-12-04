"""Minimal .env loader (KEY=VALUE lines), so provider keys never have to be typed into a shell."""

from __future__ import annotations

import os
from pathlib import Path


def load_env_file(path: Path | str = ".env") -> list[str]:
    """Load variables that are not already set. Returns the names loaded (never the values)."""
    path = Path(path)
    if not path.is_file():
        return []
    loaded = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.partition("=")
        name, value = name.strip(), value.strip().strip('"').strip("'")
        if name and name not in os.environ:
            os.environ[name] = value
            loaded.append(name)
    return loaded
