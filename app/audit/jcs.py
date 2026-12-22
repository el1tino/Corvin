"""RFC 8785, the JSON Canonicalization Scheme (JCS), for audit format 3
(brief item M1).

One JSON value has exactly one canonical byte string, so any implementation
in any language hashes an event the same way:

- no whitespace; object keys sorted by their UTF-16 code units, recursively;
  arrays keep their order;
- strings as UTF-8, escaping only the quote, the backslash and the control
  characters U+0000 to U+001F (\\b \\t \\n \\f \\r, the others as \\u00xx);
- numbers as ECMAScript writes a double (`String(x)` in JavaScript): 56.0
  is "56", 1e21 is "1e+21", 0.000001 is "0.000001", 1e-7 is "1e-7".

What RFC 8785 cannot carry is refused rather than guessed at: NaN and
infinity, integers beyond 2**53 - 1 (other implementations read numbers as
doubles), lone surrogates, keys that are not strings, and anything that is
not a JSON value (a datetime, bytes, a set). The old format turned those
into strings with str(), which another language cannot repeat.

tests/fixtures/rfc8785 holds the reference vectors; scripts/verify_audit_export.py
and scripts/check_audit_vectors.mjs carry their own copies of these rules.
"""

from __future__ import annotations

import json
import math
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1


def canonicalize(value: Any) -> bytes:
    """The RFC 8785 canonical form of `value`, as UTF-8 bytes."""
    return _serialize(value).encode("utf-8")


def loads(text: str | bytes) -> Any:
    """What canonicalize() was given, read back from what it wrote. It writes
    a large double in full (1e16 is "10000000000000000"), which Python would
    read as an integer beyond 2**53 - 1. Every other reader sees a double."""
    return json.loads(text, parse_int=_whole_number)


def _whole_number(digits: str) -> int | float:
    value = int(digits)
    return value if abs(value) <= MAX_SAFE_INTEGER else float(value)


def _serialize(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError(f"{value} is beyond the integers RFC 8785 carries exactly (2**53 - 1)")
        return str(value)
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, list | tuple):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise TypeError(f"object keys must be strings, not {type(key).__name__}")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(f"{_string(k)}:{_serialize(value[k])}" for k in keys) + "}"
    raise TypeError(f"{type(value).__name__} is not a JSON value")


def _string(text: str) -> str:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("a string holds a lone surrogate, which RFC 8785 does not allow") from exc
    # With ensure_ascii off, Python escapes exactly what RFC 8785 escapes,
    # in the same short and \u00xx (lowercase) forms.
    return json.dumps(text, ensure_ascii=False)


def _number(value: float) -> str:
    if not math.isfinite(value):
        raise ValueError(f"{value} is not a number RFC 8785 can write")
    if value == 0:
        return "0"  # -0 too
    sign = "-" if value < 0 else ""
    # repr gives the shortest digits that read back as the same double, as
    # ECMAScript does; only the layout differs.
    mantissa, _, exponent = repr(abs(value)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    all_digits = whole + fraction
    digits = all_digits.lstrip("0")
    # The value is 0.<digits> times 10**n.
    n = len(whole) + int(exponent or 0) - (len(all_digits) - len(digits))
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        text = "0." + "0" * -n + digits
    else:
        e = n - 1
        text = digits[0] + (f".{digits[1:]}" if k > 1 else "") + ("e+" if e >= 0 else "e-") + str(abs(e))
    return sign + text
