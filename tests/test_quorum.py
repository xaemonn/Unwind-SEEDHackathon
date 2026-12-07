from __future__ import annotations

import pytest

from unwind.journal import Journal, JournalSigner
from unwind.quorum import Quorum


def test_approvals_require_distinct_operators_and_bind_plan_action_and_incident(tmp_path, monkeypatch):
    monkeypatch.setenv("BR_OPERATOR_ALICE_TOKEN", "alice-secret")
    monkeypatch.setenv("BR_OPERATOR_BOB_TOKEN", "bob-secret")
    journal = Journal(tmp_path / "journal.db", JournalSigner.load_or_create(tmp_path / "key.pem"))
    try:
        quorum = Quorum(journal, 2, ("alice", "bob"))
        assert quorum.identify("alice-secret") == "alice"
        assert quorum.identify("wrong") is None
        plan = {"from_seq": 1, "steps": [2, 3]}
        assert quorum.approve("alice", "INC-0001", "confirm", plan)["approved"] == 1
        assert not quorum.approve("alice", "INC-0001", "confirm", plan)["ready"]
        restored = Quorum(journal, 2, ("alice", "bob"))
        assert restored.approve("bob", "INC-0001", "confirm", plan)["ready"]
        assert not restored.approve("alice", "INC-0001", "confirm", {"steps": [4]})["ready"]
        assert not restored.approve("alice", "INC-0001", "reinstate", plan)["ready"]
        assert not restored.approve("alice", "INC-0002", "confirm", plan)["ready"]
        with pytest.raises(ValueError, match="configured"):
            restored.approve(None, "INC-0001", "confirm", plan)
    finally:
        journal.close()


@pytest.mark.anyio
@pytest.mark.e2e
async def test_http_quorum_keeps_automatic_response_and_requires_two_for_reinstatement(tmp_path, monkeypatch):
    import httpx
    from pathlib import Path
    from scenarios.judge import System

    policy = Path("config/policy.toml").read_text(encoding="utf-8")
    policy = policy.replace("confirm_quorum = 0", "confirm_quorum = 2").replace("operators = []", 'operators = ["alice", "bob"]')
    path = tmp_path / "policy.toml"
    path.write_text(policy, encoding="utf-8")
    monkeypatch.setenv("BR_POLICY", str(path))
    monkeypatch.setenv("BR_OPERATOR_ALICE_TOKEN", "alice-test-secret")
    monkeypatch.setenv("BR_OPERATOR_BOB_TOKEN", "bob-test-secret")
    system = System(tmp_path / "system")
    await system.start()
    try:
        await system.act("support-agent", "refund_all", {"account": "ACC-EXT-7781"})
        import asyncio
        for _ in range(100):
            incidents = await system.control.incidents()
            if incidents and incidents[0]["status"] == "recovered":
                break
            await asyncio.sleep(0.05)
        assert incidents[0]["status"] == "recovered"
        async with httpx.AsyncClient(base_url=system.gateway) as http:
            route = "/control/agents/support-agent/reinstate"
            first = await http.post(route, headers={"X-Operator-Token": "alice-test-secret"})
            assert first.status_code == 202, first.text
            assert first.json()["approvals"]["approved"] == 1
            repeated = await http.post(route, headers={"X-Operator-Token": "alice-test-secret"})
            assert repeated.status_code == 202
            second = await http.post(route, headers={"X-Operator-Token": "bob-test-secret"})
            assert second.status_code == 200, second.text
            assert second.json()["mode"] == "active"
            await system.act("support-agent", "send_email", {"to": "riya@example.com", "subject": "Update", "body": "Ready"})
            await system.act("support-agent", "update_product", {"sku": "TS-03", "changes": {"description": "Unapproved edit"}})
            current = (await system.control.incidents())[-1]
            assert current["status"] == "contained"
            confirm = f"/control/incidents/{current['id']}/confirm"
            first = await http.post(confirm, headers={"X-Operator-Token": "alice-test-secret"})
            assert first.status_code == 202, first.text
            second = await http.post(confirm, headers={"X-Operator-Token": "bob-test-secret"})
            assert second.status_code == 200, second.text
            assert second.json()["status"] == "recovered"
        assert (await system.control.verify())["ok"]
    finally:
        await system.stop()
