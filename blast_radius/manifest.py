"""Tool manifests: what each upstream tool touches, how to snapshot it and how to undo it.

Manifests are configuration, not code in the protected system. They let the gateway take
before/after images and plan rollbacks for tools it did not write.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class ManifestError(ValueError):
    """The manifest file is invalid."""


class TemplateError(ValueError):
    """A template references a value that is not available."""


class Effect(StrEnum):
    READ = "read"
    WRITE = "write"          # changes a record we can snapshot
    EXTERNAL = "external"    # side effect outside the record store (payment, email)
    OPAQUE = "opaque"        # no manifest: journaled, but the gateway cannot reverse it


class UndoKind(StrEnum):
    RESTORE = "restore"
    INVERSE = "inverse"
    COMPENSATE = "compensate"
    NONE = "none"


# ----------------------------------------------------------------------------- templates
#   "{args.sku}"      -> the raw value (type preserved when the placeholder is the whole string)
#   "{neg:args.n}"    -> the value negated
#   "id-{args.sku}"   -> string interpolation
_PLACEHOLDER = re.compile(r"\{(?:(?P<fn>[a-z_]+):)?(?P<path>[A-Za-z_][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-]+)*)\}")


def resolve_path(ctx: Mapping[str, Any], dotted: str) -> Any:
    value: Any = ctx
    for part in dotted.split("."):
        if not isinstance(value, Mapping) or part not in value:
            raise TemplateError(f"'{dotted}' is not available (missing '{part}')")
        value = value[part]
    return value


def _apply(fn: str | None, value: Any) -> Any:
    if fn is None:
        return value
    if fn == "neg":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TemplateError(f"neg: expected a number, got {value!r}")
        return -value
    raise TemplateError(f"unknown template function '{fn}'")


def render(template: Any, ctx: Mapping[str, Any]) -> Any:
    """Fill placeholders in a (possibly nested) template from ``ctx``."""
    if isinstance(template, dict):
        return {key: render(value, ctx) for key, value in template.items()}
    if isinstance(template, list):
        return [render(value, ctx) for value in template]
    if not isinstance(template, str):
        return template
    whole = _PLACEHOLDER.fullmatch(template)
    if whole:
        return _apply(whole["fn"], resolve_path(ctx, whole["path"]))
    return _PLACEHOLDER.sub(lambda m: str(_apply(m["fn"], resolve_path(ctx, m["path"]))), template)


# ----------------------------------------------------------------------------- manifest model
@dataclass(frozen=True)
class CallTemplate:
    tool: str
    args: dict[str, Any]

    def render(self, ctx: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        return self.tool, render(self.args, ctx)


@dataclass(frozen=True)
class Snapshot:
    call: CallTemplate
    absent_on_error: bool = False  # an error from the snapshot tool means "record does not exist"


@dataclass(frozen=True)
class Probe:
    """Reads the live system to confirm an external effect was (or was not) undone."""

    call: CallTemplate
    field: str
    undone: Any


@dataclass(frozen=True)
class UndoSpec:
    kind: UndoKind
    call: CallTemplate | None = None
    on_created: CallTemplate | None = None
    probe: Probe | None = None
    reason: str | None = None


@dataclass(frozen=True)
class Items:
    """For collection reads: where the records are in the result, and each record's resource key."""

    path: str
    resource: str

    def keys(self, data: Any) -> list[str]:
        items = resolve_path({"result": data}, f"result.{self.path}")
        if not isinstance(items, list):
            raise TemplateError(f"'{self.path}' is not a list")
        return [str(render(self.resource, {"item": item})) for item in items]


SANDBOX_KINDS: dict[str, tuple[str, ...]] = {
    # kind -> required keys
    "merge": ("changes",),
    "add": ("field", "amount"),
    "put": ("record",),
    "delete": (),
    "fake": ("result",),
}
RECORD_SANDBOX_KINDS = {"merge", "add", "put", "delete"}  # these keep an overlay copy of the record


@dataclass(frozen=True)
class SandboxSpec:
    """How a call is emulated while its agent is contained. ``spec`` holds the kind's templates."""

    kind: str
    spec: dict[str, Any]


@dataclass(frozen=True)
class ToolManifest:
    name: str
    effect: Effect
    resource: str | None = None
    snapshot: Snapshot | None = None
    undo: UndoSpec | None = None
    untrusted: bool = False
    items: Items | None = None
    returns_record: bool = False
    creates: str | None = None
    sandbox: SandboxSpec | None = None
    ignore_fields: frozenset[str] = field(default_factory=frozenset)

    @property
    def is_collection(self) -> bool:
        return bool(self.resource) and self.resource.endswith("*")

    def resource_for(self, args: Mapping[str, Any]) -> str | None:
        """The concrete resource key for a call, or the collection pattern for collection reads."""
        if self.resource is None:
            return None
        return str(render(self.resource, {"args": args}))


def _call(raw: Any, where: str) -> CallTemplate:
    if not isinstance(raw, dict) or not isinstance(raw.get("tool"), str):
        raise ManifestError(f"{where}: expected a table with a 'tool' name")
    args = raw.get("args", {})
    if not isinstance(args, dict):
        raise ManifestError(f"{where}.args: expected a table")
    return CallTemplate(tool=raw["tool"], args=args)


def _parse_tool(name: str, raw: dict[str, Any]) -> ToolManifest:
    where = f"tools.{name}"
    try:
        effect = Effect(raw.get("effect", ""))
    except ValueError:
        raise ManifestError(f"{where}.effect must be one of read/write/external") from None
    snapshot = None
    if "snapshot" in raw:
        snapshot = Snapshot(_call(raw["snapshot"], f"{where}.snapshot"), bool(raw["snapshot"].get("absent_on_error", False)))
    undo = None
    if "undo" in raw:
        u = raw["undo"]
        try:
            kind = UndoKind(u.get("kind", ""))
        except ValueError:
            raise ManifestError(f"{where}.undo.kind must be one of {[k.value for k in UndoKind]}") from None
        probe = None
        if "probe" in u:
            p = u["probe"]
            if "field" not in p or "undone" not in p:
                raise ManifestError(f"{where}.undo.probe needs 'field' and 'undone'")
            probe = Probe(_call(p, f"{where}.undo.probe"), p["field"], p["undone"])
        undo = UndoSpec(
            kind=kind,
            call=_call(u, f"{where}.undo") if kind is not UndoKind.NONE else None,
            on_created=_call(u["on_created"], f"{where}.undo.on_created") if "on_created" in u else None,
            probe=probe,
            reason=u.get("reason"),
        )
    items = None
    if "items" in raw:
        i = raw["items"]
        if not isinstance(i, dict) or not isinstance(i.get("path"), str) or not isinstance(i.get("resource"), str):
            raise ManifestError(f"{where}.items needs 'path' and 'resource'")
        items = Items(i["path"], i["resource"])
    sandbox = None
    if "sandbox" in raw:
        s = raw["sandbox"]
        kind = s.get("kind") if isinstance(s, dict) else None
        if kind not in SANDBOX_KINDS:
            raise ManifestError(f"{where}.sandbox.kind must be one of {sorted(SANDBOX_KINDS)}")
        missing = [key for key in SANDBOX_KINDS[kind] if key not in s]
        if missing:
            raise ManifestError(f"{where}.sandbox ({kind}) needs {missing}")
        sandbox = SandboxSpec(kind, {k: v for k, v in s.items() if k != "kind"})
    returns = raw.get("returns")
    if returns not in (None, "record"):
        raise ManifestError(f"{where}.returns must be \"record\" if set")
    manifest = ToolManifest(
        name=name,
        effect=effect,
        resource=raw.get("resource"),
        snapshot=snapshot,
        undo=undo,
        untrusted=bool(raw.get("untrusted", False)),
        items=items,
        returns_record=returns == "record",
        creates=raw.get("creates"),
        sandbox=sandbox,
        ignore_fields=frozenset(raw.get("ignore_fields", [])),
    )
    _validate(manifest, where)
    return manifest


def _validate(m: ToolManifest, where: str) -> None:
    if m.effect is Effect.WRITE:
        if not m.resource or m.is_collection:
            raise ManifestError(f"{where}: a write needs a concrete 'resource' (no '*')")
        if m.snapshot is None:
            raise ManifestError(f"{where}: a write needs a 'snapshot' so before/after images can be taken")
        if m.undo is None:
            raise ManifestError(f"{where}: a write needs an 'undo' (use kind = \"none\" with a reason if impossible)")
    if m.effect is Effect.EXTERNAL and m.undo is None:
        raise ManifestError(f"{where}: an external effect needs an 'undo' (kind = \"none\" with a reason if impossible)")
    if m.undo and m.undo.kind is UndoKind.RESTORE and m.effect is not Effect.WRITE:
        raise ManifestError(f"{where}: undo kind 'restore' only applies to writes")
    if m.undo and m.undo.kind is UndoKind.NONE and not m.undo.reason:
        raise ManifestError(f"{where}: undo kind 'none' needs a 'reason' for the incident report")
    if m.items and not (m.effect is Effect.READ and m.is_collection):
        raise ManifestError(f"{where}: 'items' only applies to collection reads (resource ending in '*')")
    if m.sandbox and m.effect is Effect.READ:
        raise ManifestError(f"{where}: reads are served from the sandbox overlay automatically; no 'sandbox' needed")
    if m.sandbox and m.sandbox.kind in RECORD_SANDBOX_KINDS and (m.effect is not Effect.WRITE or m.snapshot is None):
        raise ManifestError(f"{where}: sandbox kind '{m.sandbox.kind}' needs a write with a snapshot")


class ManifestSet:
    def __init__(self, tools: Mapping[str, ToolManifest]) -> None:
        self._tools = dict(tools)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ManifestSet:
        tools = data.get("tools")
        if not isinstance(tools, dict):
            raise ManifestError("manifest must contain a [tools] table")
        return cls({name: _parse_tool(name, raw) for name, raw in tools.items()})

    @classmethod
    def from_toml(cls, path: Path | str) -> ManifestSet:
        with open(path, "rb") as fh:
            return cls.from_dict(tomllib.load(fh))

    def get(self, tool: str) -> ToolManifest:
        """Unknown tools are opaque: forwarded and journaled, never silently trusted as reversible."""
        return self._tools.get(tool) or ToolManifest(name=tool, effect=Effect.OPAQUE)

    def __contains__(self, tool: str) -> bool:
        return tool in self._tools
