from __future__ import annotations

import json
from pathlib import Path

import pytest

from glass_clerk.policy_packs import default_packs_dir, list_packs, load_pack, validate_with_pack
from glass_clerk.strict_json import load_object, write


def test_list_packs_contains_vendor_onboarding_stage_a() -> None:
    packs = list_packs(default_packs_dir())
    ids = {p.pack_id for p in packs}
    assert "vendor_onboarding_a_v1" in ids
    assert "vendor_onboarding_b_global_v1" in ids
    assert "vendor_onboarding_b_v1" in ids
    assert "vendor_onboarding_b_au_v1" in ids


def test_stage_b_global_allows_valid_global_payload() -> None:
    pack = load_pack("vendor_onboarding_b_global_v1")
    out = validate_with_pack(
        form_id="vendor-onboarding-v1",
        fields={
            "company_name": "Glass Clerk Labs",
            "tax_id": "TAX-GB-001",
            "country_code": "GB",
            "billing_email": "ops@glassclerk.example",
            "contact_name": "A Day",
        },
        pack=pack,
    )
    assert out["pack"]["stage"] == "B"
    assert out["result"]["decision"] == "allow"


def test_stage_b_global_denies_invalid_country_format() -> None:
    pack = load_pack("vendor_onboarding_b_global_v1")
    out = validate_with_pack(
        form_id="vendor-onboarding-v1",
        fields={
            "company_name": "Glass Clerk Labs",
            "tax_id": "TAX-GB-001",
            "country_code": "gb",
            "billing_email": "ops@glassclerk.example",
        },
        pack=pack,
    )
    assert out["result"]["decision"] == "deny"
    assert "invalid_format:country_code:iso2_country" in out["result"]["reasons"]


def test_validate_with_pack_allows_valid_payload() -> None:
    pack = load_pack("vendor_onboarding_a_v1")
    out = validate_with_pack(
        form_id="vendor-onboarding-v1",
        fields={
            "company_name": "Glass Clerk Labs",
            "tax_id": "12-3456789",
            "country_code": "US",
            "billing_email": "ops@glassclerk.example",
            "contact_name": "A Day",
        },
        pack=pack,
    )
    assert out["result"]["decision"] == "allow"
    assert out["pack"]["stage"] == "A"


def test_validate_with_pack_denies_missing_required() -> None:
    pack = load_pack("vendor_onboarding_a_v1")
    out = validate_with_pack(
        form_id="vendor-onboarding-v1",
        fields={
            "company_name": "Glass Clerk Labs",
            "country_code": "US",
            "billing_email": "ops@glassclerk.example",
        },
        pack=pack,
    )
    assert out["result"]["decision"] == "deny"
    assert "missing_required:tax_id" in out["result"]["reasons"]


def test_validate_with_pack_denies_unknown_field_when_strict() -> None:
    pack = load_pack("vendor_onboarding_a_v1")
    out = validate_with_pack(
        form_id="vendor-onboarding-v1",
        fields={
            "company_name": "Glass Clerk Labs",
            "tax_id": "12-3456789",
            "country_code": "US",
            "billing_email": "ops@glassclerk.example",
            "unmodeled_field": "x",
        },
        pack=pack,
    )
    assert out["result"]["decision"] == "deny"
    assert "unknown_field:unmodeled_field" in out["result"]["reasons"]


def test_stage_b_us_overlay_allows_valid_payload() -> None:
    pack = load_pack("vendor_onboarding_b_v1")
    out = validate_with_pack(
        form_id="vendor-onboarding-v1",
        fields={
            "company_name": "Glass Clerk Labs",
            "tax_id": "12-3456789",
            "country_code": "US",
            "billing_email": "ops@glassclerk.example",
            "contact_name": "A Day",
        },
        pack=pack,
    )
    assert out["pack"]["stage"] == "B"
    assert out["result"]["decision"] == "allow"


def test_stage_b_us_overlay_denies_invalid_email_format() -> None:
    pack = load_pack("vendor_onboarding_b_v1")
    out = validate_with_pack(
        form_id="vendor-onboarding-v1",
        fields={
            "company_name": "Glass Clerk Labs",
            "tax_id": "12-3456789",
            "country_code": "US",
            "billing_email": "not-an-email",
        },
        pack=pack,
    )
    assert out["result"]["decision"] == "deny"
    assert "invalid_format:billing_email:email" in out["result"]["reasons"]


def test_stage_b_us_overlay_denies_non_us_country_code() -> None:
    pack = load_pack("vendor_onboarding_b_v1")
    out = validate_with_pack(
        form_id="vendor-onboarding-v1",
        fields={
            "company_name": "Glass Clerk Labs",
            "tax_id": "12-3456789",
            "country_code": "DE",
            "billing_email": "ops@glassclerk.example",
        },
        pack=pack,
    )
    assert out["result"]["decision"] == "deny"
    assert "disallowed_value:country_code:DE" in out["result"]["reasons"]


def test_stage_b_au_allows_valid_abn_and_au_country() -> None:
    pack = load_pack("vendor_onboarding_b_au_v1")
    out = validate_with_pack(
        form_id="vendor-onboarding-v1",
        fields={
            "company_name": "Glass Clerk Labs",
            "tax_id": "51824753556",
            "country_code": "AU",
            "billing_email": "ops@glassclerk.example",
        },
        pack=pack,
    )
    assert out["pack"]["stage"] == "B"
    assert out["result"]["decision"] == "allow"


def test_stage_b_au_denies_invalid_abn_checksum() -> None:
    pack = load_pack("vendor_onboarding_b_au_v1")
    out = validate_with_pack(
        form_id="vendor-onboarding-v1",
        fields={
            "company_name": "Glass Clerk Labs",
            "tax_id": "51824753557",
            "country_code": "AU",
            "billing_email": "ops@glassclerk.example",
        },
        pack=pack,
    )
    assert out["result"]["decision"] == "deny"
    assert "invalid_format:tax_id:au_abn" in out["result"]["reasons"]


@pytest.mark.parametrize("tax_id", ["not-an-abn", "5182475355", "518247535560"])
def test_au_abn_must_have_eleven_digits_before_checksum_validation(tax_id: str) -> None:
    out = validate_with_pack(form_id="vendor-onboarding-v1", fields={
        "company_name": "Example", "tax_id": tax_id, "country_code": "AU", "billing_email": "ops@example.test",
    }, pack=load_pack("vendor_onboarding_b_au_v1"))
    assert out["result"]["decision"] == "deny"
    assert "invalid_format:tax_id:au_abn" in out["result"]["reasons"]


def test_load_pack_rejects_unknown_field_rule_keys(tmp_path: Path) -> None:
    pack_path = tmp_path / "bad.json"
    pack_path.write_text(
        json.dumps(
            {
                "pack_id": "bad",
                "form_id": "vendor-onboarding-v1",
                "workflow": "vendor_onboarding",
                "stage": "B",
                "description": "bad",
                "strict_mode": True,
                "required_fields": ["company_name", "billing_email"],
                "allowed_fields": ["company_name", "billing_email"],
                "field_rules": {"billing_email": {"formats": "email"}},
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unsupported field rule keys"):
        load_pack("bad", tmp_path)


def test_load_pack_rejects_unknown_top_level_fields(tmp_path: Path) -> None:
    source = load_object(default_packs_dir() / "vendor_onboarding_b_global_v1.json")
    source["ignored_authority_hint"] = True
    pack_path = tmp_path / "bad.json"
    pack_path.write_text(json.dumps(source), encoding="utf-8")

    with pytest.raises(ValueError, match="policy pack contains unknown fields"):
        load_pack("vendor_onboarding_b_global_v1", tmp_path)


def test_load_pack_rejects_empty_constraints_in_field_rule(tmp_path: Path) -> None:
    pack_path = tmp_path / "bad.json"
    pack_path.write_text(
        json.dumps(
            {
                "pack_id": "bad",
                "form_id": "vendor-onboarding-v1",
                "workflow": "vendor_onboarding",
                "stage": "B",
                "description": "bad",
                "strict_mode": True,
                "required_fields": ["company_name"],
                "allowed_fields": ["company_name"],
                "field_rules": {"company_name": {}},
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="field rule must declare at least one supported constraint"):
        load_pack("bad", tmp_path)


def test_load_pack_rejects_strict_mode_without_allowed_fields(tmp_path: Path) -> None:
    pack_path = tmp_path / "bad.json"
    pack_path.write_text(
        json.dumps(
            {
                "pack_id": "bad",
                "form_id": "vendor-onboarding-v1",
                "workflow": "vendor_onboarding",
                "stage": "A",
                "description": "bad",
                "strict_mode": True,
                "required_fields": ["company_name"],
                "allowed_fields": [],
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="allowed_fields is required when strict_mode=true"):
        load_pack("bad", tmp_path)


def test_packaged_policy_and_control_resources_match_repo_sources() -> None:
    root = Path(__file__).resolve().parents[1]
    packaged = default_packs_dir().parent
    for source in sorted((root / "policy_packs").glob("*.json")):
        assert load_object(packaged / "policy_packs" / source.name) == load_object(source)
    for source in sorted((root / "demo").glob("control_cases_*.json")):
        packaged_source = packaged / "control_cases" / source.name
        assert load_object(packaged_source) == load_object(source)


def test_policy_pack_normalizes_unicode_field_names_consistently(tmp_path: Path) -> None:
    pack_path = tmp_path / "unicode_pack.json"
    pack_path.write_text(
        json.dumps(
            {
                "pack_id": "unicode_pack",
                "form_id": "unicode-form",
                "workflow": "unicode_test",
                "stage": "B",
                "description": "Unicode normalization fixture",
                "strict_mode": True,
                "required_fields": ["na\u0308me"],
                "allowed_fields": ["na\u0308me"],
                "field_rules": {"na\u0308me": {"allowed_values": ["ok"]}},
            }
        ),
        encoding="utf-8",
    )

    pack = load_pack("unicode_pack", tmp_path)

    assert pack.required_fields == ("n\u00e4me",)
    assert pack.allowed_fields == ("n\u00e4me",)
    assert set(pack.field_rules) == {"n\u00e4me"}
    assert validate_with_pack(
        form_id="unicode-form",
        fields={"n\u00e4me": "ok"},
        pack=pack,
    )["result"]["decision"] == "allow"


def test_non_strict_pack_accepts_explicit_empty_field_arrays(tmp_path: Path) -> None:
    write(
        tmp_path / "empty.json",
        {
            "pack_id": "empty",
            "form_id": "empty-form",
            "workflow": "empty",
            "stage": "A",
            "description": "Explicit empty non-strict policy",
            "strict_mode": False,
            "required_fields": [],
            "allowed_fields": [],
        },
    )

    pack = load_pack("empty", tmp_path)
    assert pack.required_fields == ()
    assert pack.allowed_fields == ()


@pytest.mark.parametrize(
    "field_rules",
    [
        pytest.param(None, id="explicit_null"),
        pytest.param({"company_name": {"format": " email "}}, id="spaced_format"),
    ],
)
def test_policy_pack_rejects_malformed_field_rules_consistently(
    tmp_path: Path,
    field_rules: object,
) -> None:
    write(
        tmp_path / "bad.json",
        {
            "pack_id": "bad",
            "form_id": "bad-form",
            "workflow": "bad",
            "stage": "A",
            "description": "Malformed field rules",
            "strict_mode": False,
            "required_fields": [],
            "allowed_fields": ["company_name"],
            "field_rules": field_rules,
        },
    )

    with pytest.raises(ValueError):
        load_pack("bad", tmp_path)
