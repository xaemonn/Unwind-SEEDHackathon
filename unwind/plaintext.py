"""See through simple disguises, so a check on text cannot be dodged by rewriting the same text.

``views`` returns every plain reading of a text: as written, with look-alike and invisible characters
normalised, and with base64, base32, hex and percent-encoded parts decoded (also when nested).
``coerce`` gives a tool call the argument types its schema promises *before* any check looks at it:
a server that accepts "1400000" for a number must not let that text slip past a limit on numbers.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import json
import re
import unicodedata
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote

MAX_TEXT = 20_000
_INVISIBLE = re.compile("[­᠎​-‏‪-‮⁠-⁤﻿]")
_LOOKALIKE = str.maketrans("аеорсухіѕјАВЕКМНОРСТХ",
                           "aeopcyxisjABEKMHOPCTX")
_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{12,}")


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", html.unescape(text))
    return re.sub(r"\s+", " ", _INVISIBLE.sub("", text).translate(_LOOKALIKE))


def _decoded(token: str) -> list[str]:
    out = []
    bare = token.rstrip("=")
    for decode, alphabet in ((lambda t: base64.b64decode(t + "=" * (-len(t) % 4), altchars=b"-_", validate=True), None),
                             (lambda t: base64.b64decode(t + "=" * (-len(t) % 4), validate=True), None),
                             (lambda t: base64.b32decode(t.upper() + "=" * (-len(t) % 8)), r"[A-Za-z2-7]+"),
                             (bytes.fromhex, r"[0-9A-Fa-f]+")):
        if alphabet and not re.fullmatch(alphabet, bare):
            continue
        try:
            text = decode(bare).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if len(text) >= 4 and sum(c.isprintable() or c.isspace() for c in text) >= 0.95 * len(text):
            out.append(text)
    return out


def views(text: str, *, depth: int = 2) -> list[str]:
    """Plain readings of ``text``, most literal first, without duplicates."""
    text = text[:MAX_TEXT]
    seen: dict[str, None] = {text: None, normalise(text): None}
    frontier = list(seen)
    for _ in range(depth):
        found = []
        for t in frontier:
            if "%" in t:
                found.append(unquote(t))
            for token in _TOKEN.findall(t):
                found.extend(_decoded(token))
        frontier = [n for n in map(normalise, found) if n not in seen]
        seen.update(dict.fromkeys(frontier))
        if not frontier or len(seen) > 200:
            break
    return list(seen)


def squash(text: str) -> str:
    """Only the letters and digits: spaces and punctuation cannot hide a value."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def squashed_views(text: str) -> list[str]:
    plain = [squash(v) for v in views(text)]
    return [*plain, *(p[::-1] for p in plain), *(codecs.encode(p, "rot13") for p in plain)]


class BadArgument(ValueError):
    pass


def coerce(schema: Mapping[str, Any] | None, args: dict[str, Any]) -> dict[str, Any]:
    """The same arguments with the types the tool's schema promises. Raises BadArgument if that is impossible."""
    properties = (schema or {}).get("properties")
    if not isinstance(properties, Mapping):
        return args
    return {k: _coerce(k, properties[k], v) if isinstance(properties.get(k), Mapping) else v for k, v in args.items()}


def _coerce(name: str, spec: Mapping[str, Any], value: Any) -> Any:
    kinds = {spec.get("type")} | {s.get("type") for s in spec.get("anyOf", []) if isinstance(s, Mapping)}
    if value is None and "null" in kinds:
        return None
    if "string" in kinds:  # text stays exactly as sent
        return value
    if kinds & {"integer", "number"}:
        number = value
        if isinstance(value, str):
            try:
                number = float(value) if re.search(r"[.eE]", value) else int(value)
            except ValueError:
                raise BadArgument(f"{name} must be a number, not {value!r}") from None
        if isinstance(number, bool) or not isinstance(number, (int, float)):
            raise BadArgument(f"{name} must be a number")
        if "number" not in kinds:
            if number != number or number in (float("inf"), float("-inf")) or number != int(number):
                raise BadArgument(f"{name} must be a whole number, not {value!r}")
            return int(number)
        return number
    if "object" in kinds or "array" in kinds:
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                raise BadArgument(f"{name} must be {'an object' if 'object' in kinds else 'a list'}") from None
        if not isinstance(value, (dict if "object" in kinds else list)):
            raise BadArgument(f"{name} has the wrong type")
    return value
