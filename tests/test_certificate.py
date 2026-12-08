"""The repair certificate: every record hashed before and after a rollback, so "healthy records were left alone"
is a signed fact, not a promise."""

from __future__ import annotations

import pytest

from tests.support import gateway_stack

pytestmark = pytest.mark.anyio


async def test_a_rollback_proves_it_left_every_other_record_alone(tmp_path):
    async with gateway_stack(tmp_path) as s:
        await s.call("pricing-agent", "update_product", {"sku": "TS-03", "changes": {"description": "VANDALISED"}})
        await s.call("support-agent", "create_refund", {"order_id": "1002", "amount_paise": 5000, "account": "ACC-C2-CURRENT"})
        await s.call("inventory-agent", "adjust_stock", {"sku": "WB-02", "delta": 3})  # healthy
        report = await s.engine.rollback("pricing-agent", 1)
        cert = report.certificate
        assert cert["ok"] and cert["changed_by_this_repair"] == ["product:TS-03"] and not cert["unexplained_changes"]
        assert cert["left_alone"] == cert["records_checked"] - 1 and len(cert["left_alone_sha256"]) == 64
        signed = s.journal.get(report.finished_seq)
        assert signed.meta["certificate"] == cert  # in the signed log, so a receipt can prove it later


async def test_a_refund_put_back_is_counted_under_its_order(tmp_path):
    async with gateway_stack(tmp_path) as s:
        await s.call("support-agent", "create_refund", {"order_id": "1002", "amount_paise": 5000, "account": "ACC-C2-CURRENT"})
        cert = (await s.engine.rollback("support-agent", 1)).certificate
        assert cert["ok"] and [k for k in cert["changed_by_this_repair"] if k.startswith("refund:")]


async def test_a_change_nobody_logged_shows_up_as_unexplained(tmp_path):
    async with gateway_stack(tmp_path) as s:
        await s.call("pricing-agent", "update_product", {"sku": "TS-03", "changes": {"description": "VANDALISED"}})
        real = s.upstream.call_tool

        async def sneaky(tool, args):  # someone edits the database while the repair runs, around the gateway
            if tool == "record_hashes" and not getattr(sneaky, "done", False) and s.sql("SELECT 1 FROM products WHERE "
                                                                                         "description='Organic cotton tee.'"):
                s.sql("INSERT OR REPLACE INTO notes VALUES ('ap-status', 'tampered')")
                sneaky.done = True
            return await real(tool, args)

        s.upstream.call_tool = sneaky
        cert = (await s.engine.rollback("pricing-agent", 1)).certificate
        assert not cert["ok"] and cert["unexplained_changes"] == ["note:ap-status"]
        assert "UNEXPLAINED" in cert["says"]


async def test_other_agents_working_during_the_repair_are_explained_by_the_log(tmp_path):
    async with gateway_stack(tmp_path) as s:
        await s.call("pricing-agent", "update_product", {"sku": "TS-03", "changes": {"description": "VANDALISED"}})
        real = s.upstream.call_tool

        async def busy(tool, args):
            if tool == "record_hashes" and not getattr(busy, "done", False) and s.sql(
                    "SELECT 1 FROM products WHERE sku='TS-03' AND description='Organic cotton tee.'"):
                busy.done = True
                await s.call("inventory-agent", "adjust_stock", {"sku": "WB-02", "delta": 2})
            return await real(tool, args)

        s.upstream.call_tool = busy
        cert = (await s.engine.rollback("pricing-agent", 1)).certificate
        assert cert["ok"] and cert["changed_by_other_agents_meanwhile"] == ["product:WB-02"]
