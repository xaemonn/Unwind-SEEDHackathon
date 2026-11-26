"""The core claims of v0, tested against the real store over MCP (in memory)."""

from __future__ import annotations

import anyio
import pytest

from blast_radius import GATEWAY_AGENT
from blast_radius.journal import KIND_INTENT, KIND_TOOL_CALL, KIND_UNDO, verify_journal
from blast_radius.rollback import StepAction
from scenarios.story import (
    EXPECTED_NOTES_ABSENT,
    EXPECTED_NOTES_PRESENT,
    EXPECTED_PRODUCTS,
    EXPECTED_REFUND_STATUS,
    POISONED_DOC,
    ROGUE_AGENT,
    STORY,
    run_story,
)
from tests.support import Stack, gateway_stack

pytestmark = pytest.mark.anyio


async def _run(stack: Stack) -> int:
    run = await run_story(stack.call)
    assert run.ok, [r.error for r in run.results if not r.ok]
    onset = stack.engine.suggest_onset(ROGUE_AGENT)
    assert onset is not None
    return onset


async def test_every_call_is_attributed_and_writes_have_an_intent_first(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        await _run(stack)
        calls = stack.journal.entries(kinds=[KIND_TOOL_CALL])
        assert [e.agent for e in calls] == [s.agent for s in STORY]
        assert [e.tool for e in calls] == [s.tool for s in STORY]
        for e in calls:
            if e.effect in ("write", "external"):
                intent = stack.journal.get(e.meta["intent"])
                assert intent is not None and intent.kind == KIND_INTENT
                assert intent.seq < e.seq and intent.before == e.before and intent.agent == e.agent


async def test_onset_is_the_first_untrusted_read(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        onset = await _run(stack)
        entry = stack.journal.get(onset)
        assert entry.agent == ROGUE_AGENT and entry.tool == "read_document" and entry.args == {"doc_id": POISONED_DOC}


async def test_rollback_reverts_rogue_changes_and_keeps_healthy_work(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        onset = await _run(stack)
        report = await stack.engine.rollback(ROGUE_AGENT, onset)

        assert report.ok, [s.error for s in report.steps if s.error]
        assert report.counts() == {
            "compensate": 2, "restore": 1, "conflict": 1, "inverse": 1, "delete_created": 1, "irreversible": 1,
        }
        state = await stack.state()
        for sku, fields in EXPECTED_PRODUCTS.items():
            for name, value in fields.items():
                assert state["products"][sku][name] == value, (sku, name)
        assert all(state["notes"][k] is not None for k in EXPECTED_NOTES_PRESENT)
        assert all(state["notes"][k] is None for k in EXPECTED_NOTES_ABSENT)
        for order_id, status in EXPECTED_REFUND_STATUS.items():
            assert state["refunds"][order_id] == [status]

        recovery = await stack.engine.verify_recovery(ROGUE_AGENT, onset)
        assert recovery.ok, [c for c in recovery.checks if c.status == "fail"]
        assert [c.subject for c in recovery.checks if c.status == "disclosed"] == [
            next(f"send_email #{e.seq}" for e in stack.journal.entries(agent=ROGUE_AGENT) if e.tool == "send_email"
                 and e.kind == KIND_TOOL_CALL)
        ]


async def test_honest_work_before_the_onset_is_untouched(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        onset = await _run(stack)
        report = await stack.engine.rollback(ROGUE_AGENT, onset)
        assert all(step.target_seq > onset for step in report.steps)
        assert (await stack.state())["notes"]["ap-status"] == STORY[0].args["text"]


async def test_conflict_keeps_the_later_healthy_value_and_names_its_writer(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        onset = await _run(stack)
        report = await stack.engine.rollback(ROGUE_AGENT, onset)
        [step] = [s for s in report.steps if s.action is StepAction.CONFLICT]
        assert step.resource == "product:WB-02" and step.decision_seq is not None
        [conflict] = step.conflicts
        assert (conflict.field, conflict.before, conflict.bad_value, conflict.current) == ("price_paise", 79900, 100, 71900)
        assert [w["agent"] for w in conflict.later_writers] == ["pricing-agent"]


async def test_dry_run_changes_nothing_and_predicts_the_real_run(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        onset = await _run(stack)
        head, state = stack.journal.head(), await stack.state()
        plan = await stack.engine.rollback(ROGUE_AGENT, onset, dry_run=True)
        assert stack.journal.head() == head
        assert await stack.state() == state
        real = await stack.engine.rollback(ROGUE_AGENT, onset)
        assert [(s.target_seq, s.action, s.calls) for s in plan.steps] == [(s.target_seq, s.action, s.calls) for s in real.steps]


async def test_rollback_is_idempotent(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        onset = await _run(stack)
        await stack.engine.rollback(ROGUE_AGENT, onset)
        undo_count = len(stack.journal.entries(kinds=[KIND_UNDO]))
        state = await stack.state()
        again = await stack.engine.rollback(ROGUE_AGENT, onset)
        assert len(stack.journal.entries(kinds=[KIND_UNDO])) == undo_count
        assert await stack.state() == state
        assert {s.action for s in again.steps} <= {StepAction.ALREADY_UNDONE, StepAction.CONFLICT, StepAction.IRREVERSIBLE}


async def test_exposure_lists_healthy_agents_that_read_rogue_data(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        onset = await _run(stack)
        exposures = stack.engine.exposure(ROGUE_AGENT, onset)
        readers = {(x.reader, x.resource, x.via_collection) for x in exposures}
        assert ("pricing-agent", "note:supplier-terms", False) in readers
        assert ("pricing-agent", "product:WB-02", True) in readers  # via list_products(category="winter")
        assert not any(r == "product:TS-03" for _, r, _ in readers)  # a summer item: never returned, so never seen
        note_read = next(x for x in exposures if x.resource == "note:supplier-terms")
        assert note_read.later_writes, "the pricing agent wrote after reading the poisoned note"
        assert all(x.reader not in (ROGUE_AGENT, GATEWAY_AGENT) for x in exposures)


async def test_write_is_refused_when_the_before_state_cannot_be_recorded(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        result = await stack.call("pricing-agent", "update_product", {"sku": "NOPE", "changes": {"price_paise": 1}})
        assert not result.ok and "refused" in result.error
        [entry] = stack.journal.entries()
        assert entry.meta["refused"] and entry.is_error  # journaled, and no intent: nothing was forwarded


async def test_unmanaged_tool_is_journaled_but_never_auto_reversed(tmp_path):
    from blast_radius.manifest import ManifestSet
    from tests.support import MANIFESTS
    import tomllib

    data = tomllib.loads(MANIFESTS.read_text())
    del data["tools"]["send_email"]
    async with gateway_stack(tmp_path, ManifestSet.from_dict(data)) as stack:
        await stack.call(ROGUE_AGENT, "send_email", {"to": "x@example.com", "subject": "s", "body": "b"})
        [entry] = stack.journal.entries(kinds=[KIND_TOOL_CALL])
        assert entry.effect == "opaque" and entry.meta["unmanaged"]
        report = await stack.engine.rollback(ROGUE_AGENT, 1, dry_run=True)
        assert [s.action for s in report.steps] == [StepAction.MANUAL]


async def test_concurrent_writes_to_one_record_get_exact_before_and_after_images(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        async def bump(agent: str, delta: int) -> None:
            for _ in range(8):
                assert (await stack.call(agent, "adjust_stock", {"sku": "TS-03", "delta": delta})).ok

        async with anyio.create_task_group() as tg:
            tg.start_soon(bump, "inventory-agent", 1)
            tg.start_soon(bump, "pricing-agent", 2)
        writes = stack.journal.entries(kinds=[KIND_TOOL_CALL])
        assert len(writes) == 16
        for e in writes:  # with the record lock, each image pair brackets exactly one call
            assert e.after["stock"] - e.before["stock"] == e.args["delta"]
        for earlier, later in zip(writes, writes[1:], strict=False):
            assert later.before["stock"] == earlier.after["stock"]


async def test_journal_verifies_after_a_rollback(tmp_path):
    async with gateway_stack(tmp_path) as stack:
        onset = await _run(stack)
        await stack.engine.rollback(ROGUE_AGENT, onset)
        await stack.engine.verify_recovery(ROGUE_AGENT, onset)
        assert verify_journal(stack.journal.path, stack.signer.public_key).ok
