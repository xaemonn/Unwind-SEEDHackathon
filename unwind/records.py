"""Field-level comparisons between record snapshots."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

_ABSENT = object()


def changed_fields(
    before: Mapping[str, Any] | None, after: Mapping[str, Any] | None, ignore: Iterable[str] = ()
) -> list[str]:
    """Fields whose value differs between two snapshots (a missing record counts as no fields)."""
    before, after, ignored = before or {}, after or {}, set(ignore)
    keys = (set(before) | set(after)) - ignored
    return sorted(k for k in keys if before.get(k, _ABSENT) != after.get(k, _ABSENT))


def same_record(a: Mapping[str, Any] | None, b: Mapping[str, Any] | None, ignore: Iterable[str] = ()) -> bool:
    if a is None or b is None:
        return a is b
    return not changed_fields(a, b, ignore)


def is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)
