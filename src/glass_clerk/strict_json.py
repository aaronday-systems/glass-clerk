from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from pathlib import Path
from typing import Any, Iterable


class StrictJSONError(ValueError):
    """Input is outside Glass Clerk's deterministic JSON domain."""


def normalized_key(key: str) -> str:
    return unicodedata.normalize("NFC", key).strip()


def utf16_sort_key(value: str) -> bytes:
    """Match ECMAScript/JCS object-key ordering by UTF-16 code units."""

    return value.encode("utf-16-be")


def _reject_constant(token: str) -> Any:
    raise StrictJSONError(f"non-finite JSON number is not allowed: {token}")


def _object_from_pairs(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    normalized: dict[str, str] = {}
    for key, value in pairs:
        if key in out:
            raise StrictJSONError(f"duplicate JSON object key: {key!r}")
        canonical_key = normalized_key(key)
        prior = normalized.get(canonical_key)
        if prior is not None:
            raise StrictJSONError(
                f"normalized JSON object key collision: {prior!r} and {key!r}"
            )
        normalized[canonical_key] = key
        out[key] = value
    return out


def loads(text: str) -> Any:
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_from_pairs,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError:
        raise
    validate_value(value)
    return value


def load(path: Path) -> Any:
    return loads(path.read_text(encoding="utf-8"))


def load_object(path: Path, *, label: str = "JSON") -> dict[str, Any]:
    value = load(path)
    if not isinstance(value, dict):
        raise StrictJSONError(f"{label} root must be an object")
    return value


def validate_value(value: Any, *, path: str = "$") -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            raise StrictJSONError(f"{path}: unpaired Unicode surrogate is not allowed")
        return
    if isinstance(value, int):
        if abs(value) > 9_007_199_254_740_991:
            raise StrictJSONError(f"{path}: integer exceeds the cross-language safe range")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise StrictJSONError(f"{path}: non-finite JSON number is not allowed")
        if value.is_integer() and abs(value) > 9_007_199_254_740_991:
            raise StrictJSONError(f"{path}: integer-valued number exceeds the cross-language safe range")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            validate_value(item, path=f"{path}[{index}]")
        return
    if isinstance(value, dict):
        normalized: dict[str, str] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise StrictJSONError(f"{path}: JSON object keys must be strings")
            validate_value(key, path=f"{path}.<key>")
            canonical_key = normalized_key(key)
            prior = normalized.get(canonical_key)
            if prior is not None and prior != key:
                raise StrictJSONError(
                    f"{path}: normalized JSON object key collision: {prior!r} and {key!r}"
                )
            normalized[canonical_key] = key
            validate_value(item, path=f"{path}.{key}")
        return
    raise StrictJSONError(f"{path}: unsupported JSON value type {type(value).__name__}")


def _canonical_float(value: float) -> str:
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    token = repr(abs(value)).lower()
    mantissa, exponent_text = token.split("e", 1) if "e" in token else (token, "0")
    exponent = int(exponent_text)
    integer, fraction = mantissa.split(".", 1) if "." in mantissa else (mantissa, "")
    raw_digits = integer + fraction
    decimal_position = len(integer) + exponent
    leading_zero_count = len(raw_digits) - len(raw_digits.lstrip("0"))
    digits = raw_digits.lstrip("0").rstrip("0")
    if not digits:
        return "0"
    decimal_position -= leading_zero_count

    if decimal_position <= -6 or decimal_position > 21:
        coefficient = digits[0]
        if len(digits) > 1:
            coefficient += "." + digits[1:]
        scientific_exponent = decimal_position - 1
        exponent_sign = "+" if scientific_exponent >= 0 else ""
        return f"{sign}{coefficient}e{exponent_sign}{scientific_exponent}"
    if decimal_position <= 0:
        return f"{sign}0.{('0' * -decimal_position)}{digits}"
    if decimal_position >= len(digits):
        return f"{sign}{digits}{'0' * (decimal_position - len(digits))}"
    return f"{sign}{digits[:decimal_position]}.{digits[decimal_position:]}"


def _serialize(value: Any, *, pretty: bool, level: int = 0) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _canonical_float(value)
    if isinstance(value, list):
        if not value:
            return "[]"
        if not pretty:
            return "[" + ",".join(_serialize(item, pretty=False) for item in value) + "]"
        indent = "  " * (level + 1)
        closing = "  " * level
        return "[\n" + ",\n".join(
            indent + _serialize(item, pretty=True, level=level + 1) for item in value
        ) + f"\n{closing}]"
    if isinstance(value, dict):
        keys = sorted(value, key=utf16_sort_key)
        if not keys:
            return "{}"
        if not pretty:
            return "{" + ",".join(
                f"{_serialize(key, pretty=False)}:{_serialize(value[key], pretty=False)}"
                for key in keys
            ) + "}"
        indent = "  " * (level + 1)
        closing = "  " * level
        return "{\n" + ",\n".join(
            f"{indent}{_serialize(key, pretty=False)}: {_serialize(value[key], pretty=True, level=level + 1)}"
            for key in keys
        ) + f"\n{closing}}}"
    raise StrictJSONError(f"unsupported JSON value type {type(value).__name__}")


def canonical_dumps(value: Any) -> str:
    validate_value(value)
    return _serialize(value, pretty=False)


def canonical_bytes(value: Any) -> bytes:
    return canonical_dumps(value).encode("utf-8")


def sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def clone(value: Any) -> Any:
    return loads(canonical_dumps(value))


def pretty_dumps(value: Any) -> str:
    validate_value(value)
    return _serialize(value, pretty=True)


def write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(pretty_dumps(value) + "\n", encoding="utf-8")
