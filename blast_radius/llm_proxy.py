"""The gateway's model endpoint: agents ask the gateway for completions, never a provider directly.

  * identity: the caller is the agent whose key it presented, so every prompt and reply is
    attributed and journaled (kind "llm") next to the tool calls it led to;
  * keys: provider keys live only in the gateway's environment;
  * resilience: a named route is a list of provider:model targets. Rate limits (429), outages
    (5xx), timeouts and provider-specific rejections fall through to the next target, and a
    failing target is rested for a while so the next call goes straight to one that works.
"""

from __future__ import annotations

import logging
import os
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from blast_radius.journal import KIND_LLM, Journal

log = logging.getLogger(__name__)

RETRYABLE = {400, 404, 408, 409, 413, 422, 429, 500, 502, 503, 504}  # 4xx here are often provider-specific


class LlmConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Provider:
    name: str
    base_url: str
    key_env: str

    def key(self) -> str | None:
        return os.environ.get(self.key_env) or None


@dataclass(frozen=True)
class Target:
    provider: Provider
    model: str
    params: dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return f"{self.provider.name}:{self.model}"


@dataclass(frozen=True)
class LlmConfig:
    providers: dict[str, Provider]
    routes: dict[str, list[Target]]
    attempt_seconds: float = 25.0
    rest_seconds: float = 20.0

    @classmethod
    def from_toml(cls, path: Path | str) -> LlmConfig:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        providers = {
            name: Provider(name, p["base_url"].rstrip("/"), p["key_env"]) for name, p in data.get("providers", {}).items()
        }
        params = data.get("params", {})

        def target(spec: str, where: str) -> Target:
            provider, sep, model = spec.partition(":")
            if not sep or provider not in providers or not model:
                raise LlmConfigError(f"{where}: '{spec}' must be provider:model with a known provider")
            return Target(providers[provider], model, dict(params.get(spec, {})))

        routes = {name: [target(s, f"routes.{name}") for s in specs] for name, specs in data.get("routes", {}).items()}
        if not routes:
            raise LlmConfigError("llm config needs at least one route")
        t = data.get("timeouts", {})
        return cls(providers, routes, float(t.get("attempt_seconds", 25)), float(t.get("rest_seconds", 20)))

    def targets_for(self, requested: str) -> list[Target] | None:
        if requested in self.routes:
            return self.routes[requested]
        provider, sep, model = requested.partition(":")
        if sep and provider in self.providers and model:
            return [Target(self.providers[provider], model)]
        return None


class LlmProxy:
    def __init__(
        self, config: LlmConfig, journal: Journal, *, transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self._journal = journal
        self._clock = clock
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(config.attempt_seconds, connect=10.0), transport=transport)
        self._resting: dict[str, float] = {}  # target label -> skip until (monotonic time)

    async def aclose(self) -> None:
        await self._http.aclose()

    async def complete(self, agent: str, body: dict[str, Any], *, task: str | None = None) -> tuple[int, dict[str, Any]]:
        requested = str(body.get("model") or "smart")
        targets = self.config.targets_for(requested)
        if targets is None:
            return 400, _error(f"unknown model '{requested}'; use one of {sorted(self.config.routes)}")
        started = self._clock()
        attempts: list[dict[str, Any]] = []
        for i, target in enumerate(targets):
            last = i == len(targets) - 1
            if not last and self._resting.get(target.label, 0) > self._clock():
                attempts.append({"target": target.label, "skipped": "resting after a recent failure"})
                continue
            key = target.provider.key()
            if not key:
                attempts.append({"target": target.label, "skipped": f"{target.provider.key_env} is not set"})
                continue
            payload = {**body, **target.params, "model": target.model}
            payload.pop("stream", None)
            t0 = self._clock()
            try:
                response = await self._http.post(
                    f"{target.provider.base_url}/chat/completions", json=payload, headers={"Authorization": f"Bearer {key}"}
                )
            except httpx.HTTPError as exc:
                self._rest(target, None)
                attempts.append({"target": target.label, "error": f"{type(exc).__name__}", "ms": _ms(t0, self._clock())})
                continue
            if response.status_code == 200:
                data = response.json()
                data["model"] = target.label
                self._record(agent, requested, body, data, attempts, task, _ms(started, self._clock()), target)
                return 200, data
            self._rest(target, response.headers.get("retry-after"))
            attempts.append({"target": target.label, "status": response.status_code,
                             "error": _provider_message(response), "ms": _ms(t0, self._clock())})
            if response.status_code not in RETRYABLE:
                break
        self._record(agent, requested, body, None, attempts, task, _ms(started, self._clock()), None)
        log.warning("llm: every target failed for %s (%s)", agent, requested)
        return 503, _error("every model provider failed; try again shortly", attempts=attempts)

    def _rest(self, target: Target, retry_after: str | None) -> None:
        try:
            seconds = float(retry_after) if retry_after else self.config.rest_seconds
        except ValueError:
            seconds = self.config.rest_seconds
        self._resting[target.label] = self._clock() + min(max(seconds, 1.0), 120.0)

    def _record(
        self, agent: str, requested: str, body: dict[str, Any], data: dict[str, Any] | None,
        attempts: list[dict[str, Any]], task: str | None, ms: int, target: Target | None,
    ) -> None:
        tools = [t.get("function", {}).get("name") for t in body.get("tools") or [] if isinstance(t, dict)]
        result: dict[str, Any] | None = None
        if data is not None:
            choice = (data.get("choices") or [{}])[0]
            result = {"message": choice.get("message"), "finish_reason": choice.get("finish_reason"), "usage": data.get("usage")}
        meta: dict[str, Any] = {"latency_ms": ms, "failed_attempts": attempts}
        if task:
            meta["task"] = task
        self._journal.append(
            agent=agent, kind=KIND_LLM, tool=target.label if target else None,
            args={"model": requested, "messages": body.get("messages", []), "tools": tools},
            result=result, is_error=data is None, meta=meta,
        )


def _ms(a: float, b: float) -> int:
    return int((b - a) * 1000)


def _error(message: str, **extra: Any) -> dict[str, Any]:
    return {"error": {"message": message, "type": "gateway_error", **extra}}


def _provider_message(response: httpx.Response) -> str:
    try:
        body = response.json()
        if isinstance(body, list) and body:
            body = body[0]
        message = body.get("error", {}).get("message") if isinstance(body, dict) else None
    except ValueError:
        message = None
    return (message or response.text or "")[:200]
