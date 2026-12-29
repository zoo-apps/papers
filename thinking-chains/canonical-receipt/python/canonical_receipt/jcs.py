# SPDX-License-Identifier: Apache-2.0
"""Strict RFC 8785 (JCS) canonical JSON serializer & duplicate-key rejecting parser.

In canonical identity fields for Thinking Chains receipts, IEEE-754 floats are
prohibited (integers only) so all conforming languages emit byte-identical output
with zero rounding ambiguity.
"""

from __future__ import annotations

import json
import math
from typing import Any


class CanonicalJSONError(ValueError):
    """Raised when input violates strict RFC 8785 / integer-only canonical rules."""


def _no_duplicates_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise CanonicalJSONError(f"ERR_DUPLICATE_JSON_KEY: duplicate object key {k!r}")
        out[k] = v
    return out


def _reject_constant(val: str) -> Any:
    raise CanonicalJSONError(f"ERR_NON_FINITE_NUMBER: disallowed JSON constant {val!r}")


def loads_strict(raw: str | bytes) -> Any:
    """Parse JSON rejecting duplicate keys, NaN, Infinity, and invalid UTF-8."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise CanonicalJSONError(f"ERR_INVALID_UTF8: {exc}") from exc
    else:
        text = raw
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicates_hook,
            parse_constant=_reject_constant,
        )
    except CanonicalJSONError:
        raise
    except ValueError as exc:
        raise CanonicalJSONError(f"ERR_MALFORMED_JSON: {exc}") from exc


def _utf16_sort_key(s: str) -> bytes:
    """RFC 8785 Section 3.2.3 sorts object member names by UTF-16 code units."""
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise CanonicalJSONError(f"ERR_LONE_SURROGATE: invalid surrogate U+{cp:04X}")
    return s.encode("utf-16-be")


def _encode_str(s: str) -> str:
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise CanonicalJSONError(f"ERR_LONE_SURROGATE: invalid surrogate U+{cp:04X}")
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _encode_value(val: Any, allow_floats: bool) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        # Match IEEE-754 safe integer range so JS and Python agree identically
        if val < -9007199254740991 or val > 9007199254740991:
            raise CanonicalJSONError(
                f"ERR_INTEGER_OUT_OF_RANGE: {val} exceeds IEEE-754 safe integer bounds"
            )
        return str(val)
    if isinstance(val, float):
        if not allow_floats or not math.isfinite(val):
            raise CanonicalJSONError(
                f"ERR_FLOAT_FORBIDDEN: float {val!r} is disallowed in integer-only canonical JSON"
            )
        return json.dumps(val, ensure_ascii=False, allow_nan=False)
    if isinstance(val, str):
        return _encode_str(val)
    if isinstance(val, list):
        return "[" + ",".join(_encode_value(item, allow_floats) for item in val) + "]"
    if isinstance(val, dict):
        items = []
        for k in sorted(val.keys(), key=lambda x: _utf16_sort_key(str(x))):
            if not isinstance(k, str):
                raise CanonicalJSONError(f"ERR_NON_STRING_KEY: object key {k!r} is not a string")
            items.append(_encode_str(k) + ":" + _encode_value(val[k], allow_floats))
        return "{" + ",".join(items) + "}"
    raise CanonicalJSONError(f"ERR_UNSUPPORTED_TYPE: cannot canonicalize {type(val).__name__}")


def canonicalize(obj: Any, *, allow_floats: bool = False) -> bytes:
    """Return canonical RFC 8785 UTF-8 bytes for `obj`."""
    return _encode_value(obj, allow_floats=allow_floats).encode("utf-8")
