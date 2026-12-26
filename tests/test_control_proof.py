from __future__ import annotations

import json
from pathlib import Path

import pytest

from glass_clerk.control_proof import load_control_cases, run_control_proof
from glass_clerk.mech_gate import EXIT_FAIL_FALSE_ALLOW, run_mech_gate
from glass_clerk.mech_integration import run_shadow_mech_flow, write_json


def _cases_file() -> Path:
    return Path(__file__).resolve().parents[1] / "demo" / "control_cases_vendor_onboarding_b_global_v1.json"


def _envelope_file() -> Path:
    return Path(__file__).resolve().parents[1] / "demo" / "mech_task_envelope_vendor_onboarding_b_global_v1.json"


def test_load_control_cases_parses_expected_shape() -> None:
    loaded = load_control_cases(_cases_file())
    assert loaded["pack_id"] == "vendor_onboarding_b_global_v1"
    assert loaded["form_id"] == "vendor-onboarding-v1"
    assert len(loaded["cases"]) == 15


@pytest.mark.parametrize("patch", [{"title": " "}, {"expected_reasons": "missing"},
    {"expected_reasons": [""]}, {"expected_reasons": ["same", "same"]}])
def test_control_case_requires_nonempty_title_and_unique_reason_array(tmp_path: Path, patch: dict) -> None:
    payload = json.loads(_cases_file().read_text(encoding="utf-8"))
    payload["cases"][0].update(patch)
    candidate = tmp_path / "cases.json"
    write_json(candidate, payload)
    with pytest.raises(ValueError):
        load_control_cases(candidate)


def test_control_proof_counts_false_denials_and_fractional_error_rates(tmp_path: Path) -> None:
    payload = json.loads(_cases_file().read_text(encoding="utf-8"))
    allow = next(case for case in payload["cases"] if case["expected_decision"] == "allow")
    deny = next(case for case in payload["cases"] if case["expected_decision"] == "deny")
    payload["cases"] = [
        {**allow, "id": "correct-allow"}, {**deny, "id": "false-deny", "expected_decision": "allow"},
        {**deny, "id": "correct-deny"}, {**allow, "id": "false-allow", "expected_decision": "deny"},
    ]
    candidate = tmp_path / "cases.json"
    write_json(candidate, payload)
    report = run_control_proof(cases_file=candidate, output_json=None, output_md=None, output_kpi_json=None)
    summary = report["summary"]
    assert summary["false_allow"] == summary["false_deny"] == 1
    assert summary["expected_allow"] == summary["expected_deny"] == 2
    assert summary["false_allow_rate"] == summary["false_deny_rate"] == 0.5
    assert summary["cases_passed"] == summary["cases_failed"] == 2
    assert summary["pass_rate"] == 0.5
    assert summary["control_status"] == "FAIL"


@pytest.mark.parametrize("decision", ["allow", "deny"])
def test_control_proof_defines_zero_rate_when_a_class_is_absent(tmp_path: Path, decision: str) -> None:
    payload = json.loads(_cases_file().read_text(encoding="utf-8"))
    payload["cases"] = [case for case in payload["cases"] if case["expected_decision"] == decision]
    candidate = tmp_path / "cases.json"
    write_json(candidate, payload)
    summary = run_control_proof(cases_file=candidate, output_json=None, output_md=None, output_kpi_json=None)["summary"]
    assert summary["false_allow_rate"] == summary["false_deny_rate"] == 0.0
    assert summary["control_status"] == "PASS"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda payload: payload.update(ignored=True),
        lambda payload: payload["cases"][0].update(id=False),
        lambda payload: payload["cases"][0].update(ignored=True),
        lambda payload: payload["cases"][0].update(expected_decision=True),
    ],
)
def test_control_cases_reject_unknown_or_weakly_typed_fields(tmp_path: Path, mutate: object) -> None:
    payload = json.loads(_cases_file().read_text(encoding="utf-8"))
    mutate(payload)  # type: ignore[operator]
    candidate = tmp_path / "bad-cases.json"
    candidate.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError):
        load_control_cases(candidate)


def test_run_control_proof_emits_reports_with_zero_false_allow(tmp_path: Path) -> None:
    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    out_kpi = tmp_path / "kpi.json"

    report = run_control_proof(
        cases_file=_cases_file(),
        output_json=out_json,
        output_md=out_md,
        output_kpi_json=out_kpi,
    )

    assert report["summary"]["control_status"] == "PASS"
    assert report["summary"]["false_allow"] == 0
    assert report["summary"]["cases_total"] == 15

    assert out_json.exists()
    assert out_md.exists()
    assert out_kpi.exists()

    kpi = json.loads(out_kpi.read_text(encoding="utf-8"))
    assert kpi["control_status"] == "PASS"
    assert kpi["false_allow_rate"] == 0.0


def test_run_control_proof_json_outputs_are_reproducible_across_repeat_runs(tmp_path: Path) -> None:
    out_json_a = tmp_path / "report_a.json"
    out_json_b = tmp_path / "report_b.json"
    out_kpi_a = tmp_path / "kpi_a.json"
    out_kpi_b = tmp_path / "kpi_b.json"

    run_control_proof(cases_file=_cases_file(), output_json=out_json_a, output_md=None, output_kpi_json=out_kpi_a)
    run_control_proof(cases_file=_cases_file(), output_json=out_json_b, output_md=None, output_kpi_json=out_kpi_b)

    assert out_json_a.read_text(encoding="utf-8") == out_json_b.read_text(encoding="utf-8")
    assert out_kpi_a.read_text(encoding="utf-8") == out_kpi_b.read_text(encoding="utf-8")


def test_control_proof_exact_reason_matching_fails_on_unexpected_reasons(tmp_path: Path) -> None:
    cases_file = tmp_path / "exact_reason_cases.json"
    cases_payload = {
        "pack_id": "vendor_onboarding_b_global_v1",
        "form_id": "vendor-onboarding-v1",
        "cases": [
            {
                "id": "CASE_REASON_EXACT",
                "title": "Unexpected deny reason should fail exact reason contract",
                "fields": {
                    "company_name": "Glass Clerk Labs",
                    "tax_id": "TAX-GB-001",
                    "country_code": "g1",
                    "billing_email": "bad-email",
                    "shadow_field": "unexpected",
                },
                "expected_decision": "deny",
                "expected_reasons": ["invalid_format:billing_email:email"],
            }
        ],
    }
    cases_file.write_text(json.dumps(cases_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    report = run_control_proof(cases_file=cases_file, output_json=None, output_md=None, output_kpi_json=None)
    row = report["cases"][0]
    assert row["passed"] is False
    assert row["missing_reasons"] == []
    assert row["unexpected_reasons"] == [
        "unknown_field:shadow_field",
        "invalid_format:country_code:iso2_country",
    ]


def test_control_proof_subset_reason_matching_allows_explicit_subset_mode(tmp_path: Path) -> None:
    cases_file = tmp_path / "subset_reason_cases.json"
    cases_payload = {
        "pack_id": "vendor_onboarding_b_global_v1",
        "form_id": "vendor-onboarding-v1",
        "cases": [
            {
                "id": "CASE_REASON_SUBSET",
                "title": "Subset mode permits an explicitly partial reason contract",
                "fields": {
                    "company_name": "Glass Clerk Labs",
                    "tax_id": "TAX-GB-001",
                    "country_code": "g1",
                    "billing_email": "bad-email",
                    "shadow_field": "unexpected",
                },
                "expected_decision": "deny",
                "expected_reasons": ["invalid_format:billing_email:email"],
                "reason_match_mode": "subset",
            }
        ],
    }
    cases_file.write_text(json.dumps(cases_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    report = run_control_proof(cases_file=cases_file, output_json=None, output_md=None, output_kpi_json=None)
    row = report["cases"][0]
    assert row["passed"] is True
    assert row["missing_reasons"] == []
    assert row["unexpected_reasons"] == []
    assert row["reason_match_mode"] == "subset"


def test_false_allow_regression_is_blocked_by_mech_gate_end_to_end(tmp_path: Path) -> None:
    cases_file = tmp_path / "false_allow_cases.json"
    report_file = tmp_path / "control_proof_report.json"
    cases_payload = {
        "pack_id": "vendor_onboarding_b_global_v1",
        "form_id": "vendor-onboarding-v1",
        "cases": [
            {
                "id": "CASE_FA_01",
                "title": "Intentional false-allow regression fixture",
                "fields": {
                    "company_name": "Glass Clerk Labs",
                    "tax_id": "TAX-GB-001",
                    "country_code": "GB",
                    "billing_email": "ops@glassclerk.example",
                },
                "expected_decision": "deny",
                "expected_reasons": [],
            }
        ],
    }
    cases_file.write_text(json.dumps(cases_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report = run_control_proof(cases_file=cases_file, output_json=report_file, output_md=None, output_kpi_json=None)
    assert report["summary"]["false_allow"] == 1
    assert report["summary"]["control_status"] == "FAIL"

    out = run_shadow_mech_flow(
        envelope_path=_envelope_file(),
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_proof_report_path=report_file,
        control_cases_path=cases_file,
    )
    bundle_file = tmp_path / "mech_bound_bundle.json"
    write_json(bundle_file, out["bound_bundle"])
    exit_code, summary_json = run_mech_gate(bundle_path=bundle_file)
    summary = json.loads(summary_json)
    assert exit_code == 6
    assert summary["reason_code"] == "FAIL_BINDING"
    assert summary["side_effect_authorized"] is False
