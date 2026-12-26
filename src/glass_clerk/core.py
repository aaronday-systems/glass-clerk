from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .strict_json import canonical_dumps, normalized_key, sha256_hex, utf16_sort_key, validate_value


@dataclass(frozen=True)
class Policy:
    required_fields: tuple[str, ...] = ()
    allowed_fields: tuple[str, ...] = ()
    strict_mode: bool = True

    @staticmethod
    def from_inputs(
        required_fields: Sequence[str] | None = None,
        allowed_fields: Sequence[str] | None = None,
        strict_mode: bool = True,
    ) -> "Policy":
        if type(strict_mode) is not bool:
            raise ValueError("strict_mode must be a boolean")
        req = tuple(_normalize_names(required_fields))
        allow = tuple(_normalize_names(allowed_fields))
        if strict_mode and allow:
            missing = sorted(set(req) - set(allow))
            if missing:
                raise ValueError(f"required_fields must be present in allowed_fields: {','.join(missing)}")
        return Policy(required_fields=req, allowed_fields=allow, strict_mode=strict_mode)


def _normalize_text(value: str) -> str:
    return " ".join(value.strip().split())


def _normalize_value(value: Any) -> Any:
    if isinstance(value, str):
        return _normalize_text(value)
    if isinstance(value, list):
        return [_normalize_value(item) for item in value]
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for key in sorted(value.keys(), key=utf16_sort_key):
            normalized[normalized_key(key)] = _normalize_value(value[key])
        return normalized
    return value


def _normalize_fields(fields: Mapping[str, Any]) -> dict[str, Any]:
    validate_value(dict(fields))
    normalized: dict[str, Any] = {}
    for raw_key in sorted(fields.keys(), key=utf16_sort_key):
        if not isinstance(raw_key, str):
            raise ValueError("field keys must be strings")
        key = normalized_key(raw_key)
        if not key:
            raise ValueError("field keys must be non-empty")
        normalized[key] = _normalize_value(fields[raw_key])
    return normalized


def _normalize_names(names: Sequence[str] | None) -> list[str]:
    if names is None:
        return []
    if not isinstance(names, Sequence) or isinstance(names, (str, bytes)):
        raise ValueError("field names must be an array")
    out: list[str] = []
    seen: set[str] = set()
    for raw in names:
        if not isinstance(raw, str):
            raise ValueError("field names must be strings")
        name = normalized_key(raw)
        if not name:
            raise ValueError("field names must be non-empty")
        if name in seen:
            raise ValueError(f"field names contain a normalized-name collision: {name!r}")
        out.append(name)
        seen.add(name)
    return out


def _is_missing(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return value == ""
    if isinstance(value, (list, dict)):
        return len(value) == 0
    return False


def validate_form(form_id: str, fields: Mapping[str, Any], policy: Policy) -> dict[str, Any]:
    if not form_id:
        raise ValueError("form_id is required")
    if not isinstance(fields, Mapping):
        raise ValueError("fields must be a mapping")

    normalized_fields = _normalize_fields(fields)
    required = list(policy.required_fields)
    allowed = list(policy.allowed_fields)
    allowed_set = set(allowed)

    reasons: list[str] = []

    for name in required:
        if name not in normalized_fields or _is_missing(normalized_fields[name]):
            reasons.append(f"missing_required:{name}")

    if policy.strict_mode:
        for name in sorted(normalized_fields.keys(), key=utf16_sort_key):
            if name not in allowed_set:
                reasons.append(f"unknown_field:{name}")

    decision = "deny" if reasons else "allow"

    return {
        "spec": "glass_clerk_result_v1",
        "form_id": form_id,
        "decision": decision,
        "reasons": reasons,
        "strict_mode": policy.strict_mode,
        "required_fields": required,
        "allowed_fields": allowed,
        "submitted_fields": sorted(normalized_fields.keys(), key=utf16_sort_key),
        "normalized_fields": normalized_fields,
    }


def stable_dumps(value: Any) -> str:
    return canonical_dumps(value)


def decision_hash(result: Mapping[str, Any]) -> str:
    return sha256_hex(result)
