from __future__ import annotations

import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Mapping

from .core import Policy, decision_hash, validate_form
from .strict_json import load_object, normalized_key, utf16_sort_key


@dataclass(frozen=True)
class PolicyPack:
    pack_id: str
    form_id: str
    workflow: str
    stage: str
    description: str
    required_fields: tuple[str, ...]
    allowed_fields: tuple[str, ...]
    strict_mode: bool
    field_rules: Mapping[str, Mapping[str, Any]]


def policy_artifact_payload(pack: PolicyPack) -> dict[str, Any]:
    return {
        "allowed_fields": list(pack.allowed_fields),
        "description": pack.description,
        "field_rules": dict(pack.field_rules),
        "form_id": pack.form_id,
        "pack_id": pack.pack_id,
        "required_fields": list(pack.required_fields),
        "stage": pack.stage,
        "strict_mode": pack.strict_mode,
        "workflow": pack.workflow,
    }


def default_packs_dir() -> Path:
    return Path(str(resources.files("glass_clerk").joinpath("resources", "policy_packs")))


def _normalize_names(names: Any, *, field: str) -> tuple[str, ...]:
    if not isinstance(names, list):
        raise ValueError(f"{field} must be an array")
    out: list[str] = []
    seen: set[str] = set()
    for raw in names:
        if not isinstance(raw, str):
            raise ValueError(f"{field} entries must be strings")
        name = normalized_key(raw)
        if not name:
            raise ValueError("field names must be non-empty")
        collision_key = normalized_key(name)
        if collision_key in seen:
            raise ValueError(f"{field} contains a normalized-name collision: {name!r}")
        out.append(name)
        seen.add(collision_key)
    return tuple(out)


def _read_pack(path: Path) -> PolicyPack:
    obj = load_object(path, label="policy pack")
    allowed_pack_fields = {
        "allowed_fields",
        "description",
        "field_rules",
        "form_id",
        "pack_id",
        "required_fields",
        "stage",
        "strict_mode",
        "workflow",
    }
    unknown_pack_fields = sorted(str(key) for key in obj if key not in allowed_pack_fields)
    if unknown_pack_fields:
        raise ValueError(f"policy pack contains unknown fields: {','.join(unknown_pack_fields)}")

    pack_id_raw = obj.get("pack_id")
    form_id_raw = obj.get("form_id")
    workflow_raw = obj.get("workflow")
    stage_raw = obj.get("stage")
    description_raw = obj.get("description")
    if not all(isinstance(item, str) for item in (pack_id_raw, form_id_raw, workflow_raw, stage_raw, description_raw)):
        raise ValueError(f"pack_id, form_id, workflow, stage, and description must be strings: {path}")
    pack_id = pack_id_raw.strip()
    form_id = form_id_raw.strip()
    workflow = workflow_raw.strip()
    stage = stage_raw.strip().upper()
    description = description_raw.strip()

    if not pack_id:
        raise ValueError(f"pack_id is required: {path}")
    if not form_id:
        raise ValueError(f"form_id is required: {path}")
    if not workflow:
        raise ValueError(f"workflow is required: {path}")
    if stage not in {"A", "B", "C", "D"}:
        raise ValueError(f"stage must be one of A/B/C/D: {path}")
    if not description:
        raise ValueError(f"description is required: {path}")

    required_fields = _normalize_names(obj.get("required_fields"), field="required_fields")
    allowed_fields = _normalize_names(obj.get("allowed_fields"), field="allowed_fields")
    strict_mode = obj.get("strict_mode")
    if type(strict_mode) is not bool:
        raise ValueError(f"strict_mode must be a boolean: {path}")
    if strict_mode and not allowed_fields:
        raise ValueError(f"allowed_fields is required when strict_mode=true: {path}")
    missing_allowed = sorted(set(required_fields) - set(allowed_fields))
    if missing_allowed:
        raise ValueError(f"required_fields must be present in allowed_fields: {','.join(missing_allowed)}")
    field_rules = _normalize_field_rules(obj["field_rules"]) if "field_rules" in obj else {}
    rules_outside_allowed = sorted(set(field_rules) - set(allowed_fields))
    if rules_outside_allowed:
        raise ValueError(f"field_rules target fields outside allowed_fields: {','.join(rules_outside_allowed)}")

    return PolicyPack(
        pack_id=pack_id,
        form_id=form_id,
        workflow=workflow,
        stage=stage,
        description=description,
        required_fields=required_fields,
        allowed_fields=allowed_fields,
        strict_mode=strict_mode,
        field_rules=field_rules,
    )


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ISO2_RE = re.compile(r"^[A-Z]{2}$")
_US_EIN_RE = re.compile(r"^\d{2}-\d{7}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_FORMATS = {"email", "iso2_country", "us_ein", "au_abn", "sha256_hex"}


def _normalize_field_rules(raw: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(raw, dict):
        raise ValueError("field_rules must be an object")

    out: dict[str, dict[str, Any]] = {}
    for key in sorted(raw.keys(), key=utf16_sort_key):
        if not isinstance(key, str):
            raise ValueError("field_rules keys must be strings")
        field = normalized_key(key)
        if not field:
            raise ValueError("field_rules keys must be non-empty")
        rule = raw[key]
        if not isinstance(rule, dict):
            raise ValueError(f"field rule must be an object: {field}")

        normalized_rule: dict[str, Any] = {}
        allowed_rule_keys = {"format", "allowed_values"}
        unknown_rule_keys = sorted(str(item) for item in rule.keys() if str(item) not in allowed_rule_keys)
        if unknown_rule_keys:
            raise ValueError(f"unsupported field rule keys for {field}: {','.join(unknown_rule_keys)}")
        if "format" in rule:
            if not isinstance(rule["format"], str):
                raise ValueError(f"format must be a string for {field}")
            fmt = rule["format"]
            if fmt != fmt.strip():
                raise ValueError(f"format must be canonical without surrounding whitespace for {field}")
            if fmt not in _ALLOWED_FORMATS:
                raise ValueError(f"unsupported field format '{fmt}' for {field}")
            normalized_rule["format"] = fmt

        if "allowed_values" in rule:
            values = rule["allowed_values"]
            if not isinstance(values, list):
                raise ValueError(f"allowed_values must be a list for {field}")
            if any(not isinstance(value, str) for value in values):
                raise ValueError(f"allowed_values entries must be strings for {field}")
            normalized_rule["allowed_values"] = list(values)

        if not normalized_rule:
            raise ValueError(f"field rule must declare at least one supported constraint: {field}")

        out[field] = normalized_rule
    return out


def _check_format(value: str, fmt: str) -> bool:
    if fmt == "email":
        return bool(_EMAIL_RE.match(value))
    if fmt == "iso2_country":
        return bool(_ISO2_RE.match(value))
    if fmt == "us_ein":
        return bool(_US_EIN_RE.match(value))
    if fmt == "au_abn":
        digits = re.sub(r"\s+", "", value)
        if not re.fullmatch(r"\d{11}", digits):
            return False
        # ABN checksum: subtract 1 from first digit, weighted sum mod 89 == 0.
        nums = [int(ch) for ch in digits]
        nums[0] -= 1
        weights = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19]
        total = sum(n * w for n, w in zip(nums, weights))
        return total % 89 == 0
    if fmt == "sha256_hex":
        return bool(_SHA256_HEX_RE.match(value))
    return False


def _rule_reasons(normalized_fields: Mapping[str, Any], field_rules: Mapping[str, Mapping[str, Any]]) -> list[str]:
    reasons: list[str] = []
    for field in sorted(field_rules.keys(), key=utf16_sort_key):
        if field not in normalized_fields:
            continue
        value = normalized_fields[field]
        if value is None:
            continue

        rule = field_rules[field]
        fmt = rule.get("format")
        if fmt is not None:
            if not isinstance(value, str) or not _check_format(value, str(fmt)):
                reasons.append(f"invalid_format:{field}:{fmt}")

        allowed_values = rule.get("allowed_values")
        if allowed_values is not None:
            if not isinstance(value, str):
                reasons.append(f"invalid_type:{field}:expected_string")
            elif value not in set(allowed_values):
                reasons.append(f"disallowed_value:{field}:{value}")
    return reasons


def policy_pack_paths(packs_dir: Path | None = None) -> list[Path]:
    base = packs_dir or default_packs_dir()
    return sorted(base.glob("*.json"))


def list_packs(packs_dir: Path | None = None) -> list[PolicyPack]:
    return [_read_pack(path) for path in policy_pack_paths(packs_dir)]


def load_pack(pack_id: str, packs_dir: Path | None = None) -> PolicyPack:
    if not isinstance(pack_id, str):
        raise ValueError("pack_id must be a string")
    target = pack_id.strip()
    if not target:
        raise ValueError("pack_id is required")
    for pack in list_packs(packs_dir):
        if pack.pack_id == target:
            return pack
    raise ValueError(f"policy pack not found: {target}")


def validate_with_pack(
    *,
    form_id: str,
    fields: Mapping[str, Any],
    pack: PolicyPack,
) -> dict[str, Any]:
    if form_id != pack.form_id:
        raise ValueError(f"form_id must match policy pack form_id {pack.form_id!r}")
    policy = Policy.from_inputs(
        required_fields=pack.required_fields,
        allowed_fields=pack.allowed_fields,
        strict_mode=pack.strict_mode,
    )
    result = validate_form(form_id, fields, policy)
    extra = _rule_reasons(result["normalized_fields"], pack.field_rules)
    if extra:
        combined = result["reasons"] + extra
        # Preserve deterministic order while removing duplicates.
        result["reasons"] = list(dict.fromkeys(combined))
        result["decision"] = "deny"

    out = {
        "pack": policy_artifact_payload(pack),
        "result": result,
    }
    out["result_hash"] = decision_hash(out)
    return out
