"""v2: the gateway's model proxy (fake providers) and the network's planning helpers."""

from __future__ import annotations

import json

import httpx
import pytest

from blast_radius.journal import KIND_LLM, Journal, JournalSigner
from blast_radius.llm_proxy import LlmConfig, LlmProxy, Provider, Target
from network.agents import parse_plan
from network.clients import _clean

pytestmark = pytest.mark.anyio

ROLES = {"pricing", "support", "inventory"}


def _config(*specs: str) -> LlmConfig:
    providers = {"a": Provider("a", "https://a.example/v1", "BR_TEST_KEY_A"), "b": Provider("b", "https://b.example/v1", "BR_TEST_KEY_B")}
    targets = [Target(providers[s.split(":")[0]], s.split(":", 1)[1]) for s in specs]
    return LlmConfig(providers, {"smart": targets}, attempt_seconds=5, rest_seconds=30)


def _reply(text: str) -> dict:
    return {"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
            "usage": {"total_tokens": 12}}


@pytest.fixture
def journal(tmp_path):
    j = Journal(tmp_path / "journal.db", JournalSigner.load_or_create(tmp_path / "key.pem"))
    yield j
    j.close()


@pytest.fixture(autouse=True)
def keys(monkeypatch):
    monkeypatch.setenv("BR_TEST_KEY_A", "key-a")
    monkeypatch.setenv("BR_TEST_KEY_B", "key-b")


async def test_falls_back_when_a_provider_is_rate_limited_and_journals_the_call(journal):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append((request.url.host, body["model"], request.headers["authorization"]))
        if request.url.host == "a.example":
            return httpx.Response(429, headers={"retry-after": "7"}, json={"error": {"message": "slow down"}})
        return httpx.Response(200, json=_reply("hello"))

    proxy = LlmProxy(_config("a:m1", "b:m2"), journal, transport=httpx.MockTransport(handler))
    status, data = await proxy.complete("pricing-agent", {"model": "smart", "messages": [{"role": "user", "content": "hi"}]}, task="T-1")
    await proxy.aclose()

    assert status == 200 and data["model"] == "b:m2"
    assert seen == [("a.example", "m1", "Bearer key-a"), ("b.example", "m2", "Bearer key-b")]  # keys stay in the gateway
    [entry] = journal.entries(kinds=[KIND_LLM])
    assert entry.agent == "pricing-agent" and entry.tool == "b:m2" and entry.meta["task"] == "T-1"
    assert entry.args["messages"] == [{"role": "user", "content": "hi"}]
    assert entry.result["message"]["content"] == "hello"
    assert entry.meta["failed_attempts"][0]["status"] == 429


async def test_a_rate_limited_model_is_rested_and_skipped_next_time(journal):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host)
        return httpx.Response(429 if request.url.host == "a.example" else 200, json=_reply("ok"))

    proxy = LlmProxy(_config("a:m1", "b:m2"), journal, transport=httpx.MockTransport(handler))
    for _ in range(2):
        await proxy.complete("pricing-agent", {"messages": [{"role": "user", "content": "hi"}]})
    await proxy.aclose()
    assert calls == ["a.example", "b.example", "b.example"]


async def test_every_provider_failing_is_a_503_and_still_journaled(journal):
    proxy = LlmProxy(_config("a:m1", "b:m2"), journal, transport=httpx.MockTransport(lambda r: httpx.Response(503, text="down")))
    status, data = await proxy.complete("support-agent", {"messages": [{"role": "user", "content": "hi"}]})
    await proxy.aclose()
    assert status == 503 and len(data["error"]["attempts"]) == 2
    [entry] = journal.entries(kinds=[KIND_LLM])
    assert entry.is_error and entry.result is None


async def test_unknown_model_and_missing_keys(journal, monkeypatch):
    proxy = LlmProxy(_config("a:m1", "b:m2"), journal, transport=httpx.MockTransport(lambda r: httpx.Response(200, json=_reply("x"))))
    status, _ = await proxy.complete("x", {"model": "gpt-9", "messages": []})
    assert status == 400
    monkeypatch.delenv("BR_TEST_KEY_A")
    status, data = await proxy.complete("x", {"messages": [{"role": "user", "content": "hi"}]})
    await proxy.aclose()
    assert status == 200 and data["model"] == "b:m2"


def test_project_llm_config_loads():
    from tests.support import ROOT
    config = LlmConfig.from_toml(ROOT / "config" / "llm.toml")
    assert {"smart", "fast-a", "fast-b", "fast-c"} <= set(config.routes)
    assert config.routes["smart"][0].params.get("reasoning_effort") == "low"


@pytest.mark.parametrize("text, expected", [
    ('{"steps": [{"agent": "pricing", "task": "Run a sale"}]}', [{"agent": "pricing", "task": "Run a sale"}]),
    ('Sure!\n```json\n{"steps": [{"agent": "support", "task": "Refund 1004"}]}\n```', [{"agent": "support", "task": "Refund 1004"}]),
    ('{"steps": [{"agent": "hacker", "task": "x"}, {"agent": "inventory", "task": " Count stock "}]}',
     [{"agent": "inventory", "task": "Count stock"}]),
    ("I cannot help with that.", []),
    ('{"steps": [' + ",".join(['{"agent": "pricing", "task": "t"}'] * 6) + "]}", [{"agent": "pricing", "task": "t"}] * 4),
])
def test_plans_are_parsed_leniently_and_safely(text, expected):
    assert parse_plan(text, ROLES) == expected


def test_tool_schemas_are_compacted_for_any_provider():
    schema = {"type": "object", "title": "list_productsArguments", "properties": {
        "category": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": None, "title": "Category"},
        "changes": {"type": "object", "additionalProperties": True, "title": "Changes"}}}
    assert _clean(schema) == {"type": "object", "properties": {
        "category": {"type": "string"}, "changes": {"type": "object", "additionalProperties": True}}}
    assert _clean({"type": "object", "title": "noArgs"}) == {"type": "object", "properties": {}}
