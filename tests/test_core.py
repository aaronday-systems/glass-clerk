from __future__ import annotations

import pytest

from glass_clerk.core import Policy, decision_hash, validate_form


def test_allow_with_valid_required_fields() -> None:
    policy = Policy.from_inputs(
        required_fields=["company_name", "tax_id"],
        allowed_fields=["company_name", "tax_id"],
        strict_mode=True,
    )

    result = validate_form(
        "vendor-onboarding-v1",
        {"company_name": "  Glass   Clerk   Labs ", "tax_id": "12-3456789"},
        policy,
    )

    assert result["decision"] == "allow"
    assert result["reasons"] == []
    assert result["normalized_fields"]["company_name"] == "Glass Clerk Labs"


def test_deny_when_required_field_missing() -> None:
    policy = Policy.from_inputs(required_fields=["company_name", "tax_id"], strict_mode=True)
    result = validate_form("vendor-onboarding-v1", {"company_name": "Glass Clerk Labs"}, policy)
    assert result["decision"] == "deny"
    assert "missing_required:tax_id" in result["reasons"]


def test_deny_unknown_field_in_strict_mode() -> None:
    policy = Policy.from_inputs(
        required_fields=["company_name"],
        allowed_fields=["company_name"],
        strict_mode=True,
    )
    result = validate_form(
        "vendor-onboarding-v1",
        {"company_name": "Glass Clerk Labs", "extra_note": "hello"},
        policy,
    )
    assert result["decision"] == "deny"
    assert "unknown_field:extra_note" in result["reasons"]


def test_allow_unknown_field_in_relaxed_mode() -> None:
    policy = Policy.from_inputs(
        required_fields=["company_name"],
        allowed_fields=["company_name"],
        strict_mode=False,
    )
    result = validate_form(
        "vendor-onboarding-v1",
        {"company_name": "Glass Clerk Labs", "extra_note": "hello"},
        policy,
    )
    assert result["decision"] == "allow"


def test_strict_empty_allowlist_denies_every_submitted_field() -> None:
    policy = Policy.from_inputs(
        required_fields=["required"],
        allowed_fields=[],
        strict_mode=True,
    )
    result = validate_form(
        "security-audit-v1",
        {"required": "present", "unexpected": "attacker-controlled"},
        policy,
    )
    assert result["decision"] == "deny"
    assert result["reasons"] == [
        "unknown_field:required",
        "unknown_field:unexpected",
    ]


def test_direct_strict_empty_policy_cannot_bypass_unknown_field_check() -> None:
    result = validate_form(
        "security-audit-v1",
        {"unexpected": "attacker-controlled"},
        Policy(allowed_fields=(), strict_mode=True),
    )
    assert result["decision"] == "deny"
    assert result["reasons"] == ["unknown_field:unexpected"]


def test_empty_allowlist_preserves_closed_and_relaxed_set_semantics() -> None:
    strict_result = validate_form(
        "security-audit-v1",
        {},
        Policy.from_inputs(allowed_fields=[], strict_mode=True),
    )
    relaxed_result = validate_form(
        "security-audit-v1",
        {"unexpected": "allowed-in-relaxed-mode"},
        Policy.from_inputs(allowed_fields=[], strict_mode=False),
    )
    assert strict_result["decision"] == "allow"
    assert relaxed_result["decision"] == "allow"


def test_hash_is_deterministic_for_same_input() -> None:
    policy = Policy.from_inputs(required_fields=["company_name"])
    result_a = validate_form("vendor-onboarding-v1", {"company_name": "Glass Clerk Labs"}, policy)
    result_b = validate_form("vendor-onboarding-v1", {"company_name": "Glass Clerk Labs"}, policy)
    assert decision_hash(result_a) == decision_hash(result_b)


@pytest.mark.parametrize("value", [None, "", "  ", [], {}])
def test_present_but_empty_required_field_is_denied(value: object) -> None:
    result = validate_form("form", {"required": value},
                           Policy.from_inputs(required_fields=["required"], allowed_fields=["required"]))
    assert result["decision"] == "deny"
    assert result["reasons"] == ["missing_required:required"]


@pytest.mark.parametrize("value", [False, 0, ["item"], {"key": "value"}])
def test_falsy_scalars_and_nonempty_containers_are_present(value: object) -> None:
    assert validate_form("form", {"required": value},
                         Policy.from_inputs(required_fields=["required"], allowed_fields=["required"]))["decision"] == "allow"


def test_policy_defaults_to_strict_and_rejects_string_or_duplicate_field_lists() -> None:
    result = validate_form("form", {"unexpected": "value"}, Policy.from_inputs(allowed_fields=[]))
    assert result["decision"] == "deny"
    for names in ("name", ["name", " name "]):
        with pytest.raises(ValueError):
            Policy.from_inputs(required_fields=names)
