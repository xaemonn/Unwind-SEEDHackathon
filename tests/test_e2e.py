"""Over real HTTP with separate store and gateway processes."""

from __future__ import annotations

import anyio
import pytest

from scenarios.demo_v0 import run_demo
from scenarios.drills import run_drills


@pytest.mark.e2e
def test_every_fault_drill_passes(tmp_path):
    lines: list[str] = []
    passed = anyio.run(lambda: run_drills(tmp_path / "drills", out=lines.append))
    assert passed, "\n".join(lines)


@pytest.mark.e2e
def test_demo_passes_end_to_end(tmp_path):
    lines: list[str] = []
    passed = anyio.run(lambda: run_demo(tmp_path / "demo", tamper=True, out=lines.append))
    assert passed, "\n".join(lines)
