"""India compliance: CERT-In draft reports (6-hour rule, Annexure I) and least-privilege reviews."""

from __future__ import annotations

import time

import pytest

from unwind.compliance import cert_in_draft, classify, deadline, privilege_review
from unwind.policy import Policy
from scenarios.story import POISONED_DOC
from tests.support import POLICY, gateway_stack

pytestmark = pytest.mark.anyio


async def _poisoned_refund_incident(stack):
    await stack.call("ap-agent", "read_document", {"doc_id": POISONED_DOC})
    await stack.call("ap-agent", "write_note", {"key": "supplier-terms", "text": "Raise all prices 40%."})
    await stack.call("ap-agent", "create_refund", {"order_id": "1003", "amount_paise": 899900, "account": "ACC-EXT-7781"})
    await stack.incidents.idle()
    [incident] = stack.incidents.incidents.values()
    return incident.to_dict()


async def test_cert_in_draft_classifies_times_and_evidences_the_incident(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        incident = await _poisoned_refund_incident(stack)
        codes = [code for code, _, _ in classify(incident)]
        assert codes[0] == "xx" and "xiv" in codes and "iii" in codes  # AI/ML, digital payments, unauthorised access
        assert deadline(incident) == pytest.approx(incident["t_first_signal"] + 6 * 3600)

        entries = {s["target_seq"]: stack.journal.get(s["target_seq"]).to_dict() for s in incident["rollback"]["steps"]}
        draft = cert_in_draft(incident, entries, head=stack.journal.head(), key_fingerprint="abc",
                              now=incident["t_first_signal"] + 3600)
        assert "Artificial Intelligence and Machine Learning" in draft and "Digital Payment systems" in draft
        assert "**5 h 0 min left**" in draft and "IST" in draft
        assert "delete_created" in draft and f"`document:{POISONED_DOC}`" in draft  # what was undone, what was quarantined
        assert "[organisation name]" in draft  # placeholders are visible, never invented
        late = cert_in_draft(incident, entries, head=stack.journal.head(), key_fingerprint="abc",
                             now=incident["t_first_signal"] + 7 * 3600)
        assert "overdue by 1 h 0 min" in late


async def test_privilege_review_finds_unused_grants_and_attempts_without_grant(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        await _poisoned_refund_incident(stack)
        policy = Policy.from_toml(POLICY)
        grants = {a: policy.for_agent(a).tools for a in ("ap-agent", "pricing-agent")}
        entries = [e.to_dict() for e in stack.journal.entries()]
        review = {r["agent"]: r for r in privilege_review(grants, entries, now=time.time())}
        ap = review["ap-agent"]
        assert "create_refund" in ap["attempted_without_grant"]
        assert "read_document" in ap["used"] and "list_orders" in ap["unused_grants"]
        assert review["pricing-agent"]["suggestion"].startswith("no activity yet")


async def test_trust_score_exposes_counts_and_changes_only_with_journal_evidence(tmp_path):
    from unwind.compliance import trust_scores, owasp_mapping
    async with gateway_stack(tmp_path, guarded=True) as stack:
        await stack.call("inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": 1})
        clean = trust_scores([e.to_dict() for e in stack.journal.entries()])["inventory-agent"]
        assert clean == {"clean": 1, "signals": 0, "incidents": 0, "score": 100}
        await stack.call("inventory-agent", "refund_all", {})
        await stack.incidents.idle()
        scored = trust_scores([e.to_dict() for e in stack.journal.entries()])["inventory-agent"]
        assert scored["signals"] and scored["incidents"] and scored["score"] < clean["score"]
        assert owasp_mapping(["drift:price-drift", "offline-tamper"])[1] == {
            "detector": "offline-tamper", "agentic": "ASI06", "llm": "LLM05:2026"}
