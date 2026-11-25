"""Full demo over real HTTP with separate store and gateway processes."""

from __future__ import annotations

import anyio
import pytest

from scenarios.demo_v0 import run_demo


@pytest.mark.e2e
def test_demo_passes_end_to_end(tmp_path):
    lines: list[str] = []
    passed = anyio.run(lambda: run_demo(tmp_path / "demo", tamper=True, out=lines.append))
    assert passed, "\n".join(lines)
