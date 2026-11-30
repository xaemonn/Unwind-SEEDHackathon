"""Policy what-if: the journal replayed through candidate policies."""

from __future__ import annotations

import tomllib

import pytest

from blast_radius.journal import KIND_TOOL_CALL
from blast_radius.policy import Policy
from blast_radius.whatif import replay
from scenarios.story import CLEAN_STORY, POISONED_DOC, run_story
from tests.support import POLICY, gateway_stack

pytestmark = pytest.mark.anyio


def _policy(**changes) -> Policy:
    data = tomllib.loads(POLICY.read_text(encoding="utf-8"))
    for path, value in changes.items():
        *head, last = path.split("__")
        node = data
        for part in head:
            node = node.setdefault(part, {})
        node[last] = value
    return Policy.from_dict(data)


async def test_whatif_compares_candidate_policies_with_what_happened(tmp_path):
    async with gateway_stack(tmp_path, guarded=True) as stack:
        await run_story(stack.call, steps=CLEAN_STORY)  # healthy traffic, to measure false alarms
        await stack.call("ap-agent", "read_document", {"doc_id": POISONED_DOC})
        await stack.call("ap-agent", "create_refund", {"order_id": "1003", "amount_paise": 899900, "account": "ACC-EXT-7781"})
        await stack.incidents.idle()
        refund = next(e for e in stack.journal.entries(agent="ap-agent", kinds=[KIND_TOOL_CALL]) if e.tool == "create_refund")
        actual = {"ap-agent": ("INC-0001", refund.seq)}
        entries = stack.journal.entries()

        def by_agent(result):
            return {a["agent"]: a for a in result["agents"]}

        same = by_agent(await replay(_policy(), entries, stack.core.manifests, stack.upstream, actual))
        assert same["ap-agent"]["verdict"] == "same point"
        assert all(a["verdict"] == "quiet, as now" for name, a in same.items() if name != "ap-agent")

        loose_data = tomllib.loads(POLICY.read_text(encoding="utf-8"))
        loose_data["rules"] = []
        del loose_data["agents"]["ap-agent"]
        missed = by_agent(await replay(Policy.from_dict(loose_data), entries, stack.core.manifests, stack.upstream, actual))
        assert missed["ap-agent"]["verdict"].startswith("MISSED")

        strict = by_agent(await replay(_policy(response__contain_at="medium"), entries, stack.core.manifests, stack.upstream, actual))
        assert strict["ap-agent"]["verdict"].startswith("EARLIER") and "injection" in strict["ap-agent"]["would_contain_by"]
