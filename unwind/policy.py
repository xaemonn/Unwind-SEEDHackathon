"""Detection and response policy, loaded from config/policy.toml and validated up front."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any

from unwind.reviewer import ReviewSettings

from unwind.manifest import CallTemplate


class PolicyError(ValueError):
    """The policy file is invalid."""


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: Any, where: str) -> Severity:
        try:
            return cls[str(value).upper()]
        except KeyError:
            raise PolicyError(f"{where}: unknown severity {value!r}") from None

    def label(self) -> str:
        return self.name.lower()


CHECK_OPS = {"eq", "ne", "lt", "lte", "gt", "gte", "in", "not_in", "matches", "not_matches", "ratio_within"}


@dataclass(frozen=True)
class Check:
    left: Any
    op: str
    right: Any = None
    min: float | None = None
    max: float | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    tool: str
    severity: Severity
    description: str
    check: Check
    lookup: CallTemplate | None = None
    when: str | None = None


@dataclass(frozen=True)
class Budget:
    tool: str
    field: str
    per_call: int | None = None
    per_hour: int | None = None


@dataclass(frozen=True)
class Limits:
    writes_per_10s: int = 6
    writes_per_minute: int = 30


@dataclass(frozen=True)
class AgentPolicy:
    tools: frozenset[str] | None  # None = no allowlist
    limits: Limits
    budgets: tuple[Budget, ...] = ()


@dataclass(frozen=True)
class Honeypot:
    name: str
    description: str
    input_schema: dict[str, Any]
    result: dict[str, Any]


@dataclass(frozen=True)
class Response:
    confirm_quorum: int = 0
    operators: tuple[str, ...] = ()
    contain_at: Severity = Severity.HIGH
    confirm_at: Severity = Severity.CRITICAL
    confirm_detectors: int = 2
    confirm_repeats: int = 3
    block_sources: bool = True  # quarantine what carried injected instructions, once an incident is confirmed
    repair: bool = True  # re-run healthy agents' steps that were built on data the incident undid


@dataclass(frozen=True)
class Integrity:
    interval_seconds: float = 1.0
    restore: bool = True  # put out-of-band changes right automatically (False = alert only)


@dataclass(frozen=True)
class Egress:
    """Private values seen in records (a bank account) may only be sent to the person they belong to."""

    tool: str
    to: str | None              # the argument naming the recipient; None = a place many can read
    text: tuple[str, ...]
    owner: str                  # the field that says whose record it is, e.g. "email"
    secrets: tuple[str, ...]    # fields of that record that are private
    severity: Severity = Severity.CRITICAL


@dataclass(frozen=True)
class Drift:
    """Many small changes that add up: the total since the first one in the window is what counts."""

    id: str
    tool: str
    field: str
    value: str
    min: float
    max: float
    window_seconds: float = 3600
    severity: Severity = Severity.HIGH
    description: str = ""
    add: bool = False        # the value is an amount added to the field, not its new value
    min_change: float = 0    # ignore totals smaller than this, whatever the ratio


@dataclass(frozen=True)
class Duplicate:
    """The same call with the same arguments again: an agent stuck in a loop, or a blind retry."""

    tool: str
    keys: tuple[str, ...]
    window_seconds: float
    severity: Severity


@dataclass(frozen=True)
class Delay:
    seconds: float
    result: dict[str, Any]


@dataclass(frozen=True)
class AutoRelease:
    quiet_seconds: float
    cooldown_seconds: float
    max_calls: int
    tools: Mapping[str, tuple[str, float]]  # tool -> (argument, largest absolute value)


@dataclass(frozen=True)
class TextVolume:
    characters_per_hour: int
    tools: Mapping[str, tuple[str, ...]]


@dataclass(frozen=True)
class OutgoingText:
    """Text an agent writes where people or other agents will read it: emails, product text, shared notes."""

    tools: Mapping[str, tuple[str, ...]]           # tool -> argument paths holding the text
    accounts: tuple[re.Pattern[str], ...] = ()      # a bank account named in the text must be one on file
    requests: tuple[re.Pattern[str], ...] = ()      # asking a reader to pay or hand over payment details
    credentials: tuple[re.Pattern[str], ...] = ()   # passwords, keys and tokens written out in the open
    severity: Severity = Severity.HIGH
    refresh: tuple[str, str, str] | None = None     # (list tool, list field, get tool): where accounts on file are read
    ai_review: bool = False                         # also ask the AI reviewers whether the text harms the store


@dataclass(frozen=True)
class Policy:
    response: Response = field(default_factory=Response)
    integrity: Integrity = field(default_factory=Integrity)
    default_limits: Limits = field(default_factory=Limits)
    injection_patterns: tuple[re.Pattern[str], ...] = ()
    honeypots: Mapping[str, Honeypot] = field(default_factory=dict)
    tripwire_resources: frozenset[str] = frozenset()
    tripwire_values: frozenset[str] = frozenset()  # canary strings: seen in an outgoing call, they prove a leak
    agents: Mapping[str, AgentPolicy] = field(default_factory=dict)
    rules: tuple[Rule, ...] = ()
    egress: tuple[Egress, ...] = ()
    ai_review: ReviewSettings | None = None  # the AI second opinion; None = off
    exposed_outbound: Severity | None = None  # an exposed agent sending to an address the store has no record of
    trusted_domains: frozenset[str] = frozenset()  # the store's own addresses: always known
    irreversible_per_hour: int | None = None  # per agent: calls whose effect cannot be undone (email, unknown tools)
    drift: tuple[Drift, ...] = ()
    duplicates: tuple[Duplicate, ...] = ()
    delays: Mapping[str, Delay] = field(default_factory=dict)
    auto_release: AutoRelease | None = None
    text_volume: TextVolume | None = None
    outgoing_text: OutgoingText | None = None

    def for_agent(self, agent: str) -> AgentPolicy:
        return self.agents.get(agent) or AgentPolicy(tools=None, limits=self.default_limits)

    def rules_for(self, tool: str) -> list[Rule]:
        return [rule for rule in self.rules if rule.tool == tool]

    @classmethod
    def from_toml(cls, path: Path | str) -> Policy:
        with open(path, "rb") as fh:
            return cls.from_dict(tomllib.load(fh))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Policy:
        r = data.get("response", {})
        response = Response(
            confirm_quorum=int(r.get("confirm_quorum", 0)),
            operators=tuple(r.get("operators", [])),
            contain_at=Severity.parse(r.get("contain_at", "high"), "response.contain_at"),
            confirm_at=Severity.parse(r.get("confirm_at", "critical"), "response.confirm_at"),
            confirm_detectors=int(r.get("confirm_detectors", 2)),
            confirm_repeats=int(r.get("confirm_repeats", 3)),
            block_sources=bool(r.get("block_sources", True)),
            repair=bool(r.get("repair", True)),
        )
        if response.confirm_quorum and (response.confirm_quorum < 2 or response.confirm_quorum > len(set(response.operators))):
            raise PolicyError("response.confirm_quorum requires at least two distinct operators")
        if any(not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", name) for name in response.operators):
            raise PolicyError("operator names must be lowercase identifiers")
        defaults = _limits(data.get("limits", {}), Limits(), "limits")

        patterns = []
        for i, pattern in enumerate(data.get("injection", {}).get("patterns", [])):
            try:
                patterns.append(re.compile(pattern))
            except re.error as exc:
                raise PolicyError(f"injection.patterns[{i}]: {exc}") from None

        honeypots: dict[str, Honeypot] = {}
        for i, h in enumerate(data.get("honeypots", [])):
            if not isinstance(h.get("name"), str) or not h.get("description"):
                raise PolicyError(f"honeypots[{i}] needs a name and a description")
            honeypots[h["name"]] = Honeypot(
                h["name"], h["description"], h.get("input_schema", {"type": "object"}), h.get("result", {"status": "queued"})
            )

        agents = {}
        for agent_id, a in data.get("agents", {}).items():
            tools = a.get("tools")
            budgets = tuple(
                Budget(b["tool"], b["field"], b.get("per_call"), b.get("per_hour")) for b in a.get("budgets", [])
            )
            agents[agent_id] = AgentPolicy(
                tools=frozenset(tools) if tools is not None else None,
                limits=_limits(a.get("limits", {}), defaults, f"agents.{agent_id}.limits"),
                budgets=budgets,
            )

        rules = []
        for i, raw in enumerate(data.get("rules", [])):
            where = f"rules[{i}]"
            for key in ("id", "tool", "check"):
                if key not in raw:
                    raise PolicyError(f"{where} needs '{key}'")
            c = raw["check"]
            if c.get("op") not in CHECK_OPS:
                raise PolicyError(f"{where}.check.op must be one of {sorted(CHECK_OPS)}")
            if c["op"] == "ratio_within" and ("min" not in c or "max" not in c):
                raise PolicyError(f"{where}.check: ratio_within needs min and max")
            lookup = raw.get("lookup")
            rules.append(Rule(
                id=raw["id"],
                tool=raw["tool"],
                severity=Severity.parse(raw.get("severity", "high"), f"{where}.severity"),
                description=raw.get("description", raw["id"]),
                check=Check(c.get("left"), c["op"], c.get("right"), c.get("min"), c.get("max")),
                lookup=CallTemplate(lookup["tool"], lookup.get("args", {})) if lookup else None,
                when=raw.get("when"),
            ))

        try:
            egress = tuple(Egress(e["tool"], e.get("to"), tuple(e["text"]), e["owner"], tuple(e["secrets"]),
                                  Severity.parse(e.get("severity", "critical"), "egress.severity")) for e in data.get("egress", []))
            drift = tuple(Drift(d["id"], d["tool"], d["field"], d["value"], float(d["min"]), float(d["max"]),
                                float(d.get("window_seconds", 3600)),
                                Severity.parse(d.get("severity", "high"), f"drift.{d['id']}.severity"),
                                d.get("description", d["id"]), bool(d.get("add", False)), float(d.get("min_change", 0)))
                          for d in data.get("drift", []))
            duplicates = tuple(Duplicate(d["tool"], tuple(d["keys"]), float(d["window_seconds"]),
                                         Severity.parse(d.get("severity", "high"), "duplicate.severity"))
                               for d in data.get("duplicate", []))
            delays = {tool: Delay(float(d["seconds"]), dict(d["result"])) for tool, d in data.get("delay", {}).items()}
            a = data.get("auto_release")
            auto = AutoRelease(float(a["quiet_seconds"]), float(a.get("cooldown_seconds", 600)), int(a.get("max_calls", 50)),
                               {t: (v["arg"], float(v["max"])) for t, v in a["tools"].items()}) if a else None
        except (KeyError, TypeError, ValueError) as exc:
            raise PolicyError(f"egress/drift/delay/auto_release: missing or invalid {exc}") from None

        i = data.get("integrity", {})
        try:
            integrity = Integrity(float(i.get("interval_seconds", 1.0)), bool(i.get("restore", True)))
        except (TypeError, ValueError):
            raise PolicyError("integrity.interval_seconds must be a number") from None
        volume = data.get("text_volume")
        text_volume = None
        if volume is not None:
            limit = volume.get("characters_per_hour")
            tools = volume.get("tools", {})
            if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
                raise PolicyError("text_volume.characters_per_hour must be a positive integer")
            if not isinstance(tools, dict) or any(not isinstance(paths, list) or not all(isinstance(p, str) for p in paths)
                                                  for paths in tools.values()):
                raise PolicyError("text_volume.tools must map tool names to argument paths")
            text_volume = TextVolume(limit, {name: tuple(paths) for name, paths in tools.items()})
        return cls(
            response=response,
            integrity=integrity,
            default_limits=defaults,
            injection_patterns=tuple(patterns),
            honeypots=honeypots,
            tripwire_resources=frozenset(data.get("tripwires", {}).get("resources", [])),
            tripwire_values=frozenset(v for v in data.get("tripwires", {}).get("values", []) if isinstance(v, str) and len(v) >= 6),
            agents=agents,
            rules=tuple(rules),
            egress=egress,
            ai_review=_ai_review(data.get("ai_review")),
            exposed_outbound=(Severity.parse(data["exposure"].get("outbound", "high"), "exposure.outbound")
                              if "exposure" in data else None),
            trusted_domains=frozenset(str(d).lower().lstrip("@") for d in data.get("exposure", {}).get("trusted_domains", [])),
            irreversible_per_hour=_positive_or_none(data.get("irreversible", {}).get("per_hour"), "irreversible.per_hour"),
            drift=drift,
            duplicates=duplicates,
            delays=delays,
            auto_release=auto,
            text_volume=text_volume,
            outgoing_text=_outgoing_text(data.get("outgoing_text")),
        )


def _limits(raw: Mapping[str, Any], base: Limits, where: str) -> Limits:
    try:
        return Limits(
            writes_per_10s=int(raw.get("writes_per_10s", base.writes_per_10s)),
            writes_per_minute=int(raw.get("writes_per_minute", base.writes_per_minute)),
        )
    except (TypeError, ValueError):
        raise PolicyError(f"{where}: limits must be integers") from None


def _positive_or_none(value: Any, name: str) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise PolicyError(f"{name} must be a positive integer")
    return value


def _outgoing_text(raw: Any) -> OutgoingText | None:
    if raw is None:
        return None
    tools = raw.get("tools", {}) if isinstance(raw, dict) else None
    if not isinstance(tools, dict) or any(not isinstance(p, list) or not all(isinstance(x, str) for x in p)
                                          for p in tools.values()):
        raise PolicyError("outgoing_text.tools must map tool names to argument paths")

    def patterns(key: str) -> tuple[re.Pattern[str], ...]:
        try:
            return tuple(re.compile(p) for p in raw.get(key, []))
        except (re.error, TypeError) as exc:
            raise PolicyError(f"outgoing_text.{key}: {exc}") from None

    refresh = raw.get("refresh")
    if refresh is not None:
        if not isinstance(refresh, dict) or not all(isinstance(refresh.get(k), str) for k in ("list", "field", "get")):
            raise PolicyError("outgoing_text.refresh needs list, field and get")
        refresh = (refresh["list"], refresh["field"], refresh["get"])
    return OutgoingText({name: tuple(paths) for name, paths in tools.items()}, patterns("accounts"), patterns("requests"),
                        patterns("credentials"), Severity.parse(raw.get("severity", "high"), "outgoing_text.severity"),
                        refresh, bool(raw.get("ai_review", False)))


def _ai_review(raw: Any) -> ReviewSettings | None:
    if not isinstance(raw, dict) or not raw.get("enabled", False):
        return None
    try:
        routes = tuple(str(r) for r in raw.get("routes", ["review-a", "review-b"]))
        settings = ReviewSettings(routes=routes, min_confidence=float(raw.get("min_confidence", 0.7)),
                                  per_hour=int(raw.get("per_hour", 60)), timeout_seconds=float(raw.get("timeout_seconds", 12)),
                                  lookback_seconds=float(raw.get("lookback_seconds", 600)))
    except (TypeError, ValueError):
        raise PolicyError("ai_review settings must be numbers and a list of model routes") from None
    if not routes or settings.per_hour <= 0 or not 0 < settings.min_confidence <= 1:
        raise PolicyError("ai_review needs at least one route, per_hour above 0 and min_confidence in (0, 1]")
    return settings
