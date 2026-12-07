from __future__ import annotations

import pytest

from scenarios.judge import System
from scenarios.judge_attacks import ATTACKS, run_attack


@pytest.mark.anyio
@pytest.mark.e2e
@pytest.mark.parametrize("kind", list(ATTACKS))
async def test_measured_attack_preserves_healthy_work(tmp_path, kind):
    system = System(tmp_path / kind)
    await system.start()
    try:
        result = await run_attack(system, kind)
        assert result["detected"], result
        assert result["ok"], result
        assert result["healthy_writes_kept"] == result["healthy_writes_expected"] == 1
    finally:
        await system.stop()
