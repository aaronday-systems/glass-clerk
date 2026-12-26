from __future__ import annotations

import json
from pathlib import Path

from glass_clerk.ae_intake import derive_intake_fields_from_ae_verification
from glass_clerk.control_proof import run_control_proof
from glass_clerk.mech_gate import EXIT_FAIL_BINDING, run_mech_gate
from glass_clerk.mech_integration import run_shadow_mech_flow, write_json
from glass_clerk.policy_packs import load_pack, validate_with_pack
from glass_clerk.verification import build_verification_result


ROOT = Path(__file__).resolve().parents[1]
CASES_FILE = ROOT / "demo" / "control_cases_intake_routing_v1.json"
ENVELOPE_FILE = ROOT / "demo" / "mech_task_envelope_intake_routing_v1.json"


def _allow_fields() -> dict[str, str]:
    return {
        "route_intent": "artifact_handoff",
        "run_report_schema": "intake.run.report.v1",
        "source_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "ae_all_steps_verified": "true",
        "ae_min_proof_tier": "bundle_integrity",
        "requested_route_action": "emit_governed_artifacts",
    }


def test_intake_routing_pack_allows_verified_governed_handoff() -> None:
    pack = load_pack("intake_routing_v1")

    result = validate_with_pack(form_id="intake-routing-v1", fields=_allow_fields(), pack=pack)

    assert result["result"]["decision"] == "allow"
    assert result["result"]["reasons"] == []


def test_intake_routing_pack_denies_unverified_steps() -> None:
    pack = load_pack("intake_routing_v1")
    fields = _allow_fields()
    fields["ae_all_steps_verified"] = "false"

    result = validate_with_pack(form_id="intake-routing-v1", fields=fields, pack=pack)

    assert result["result"]["decision"] == "deny"
    assert result["result"]["reasons"] == ["disallowed_value:ae_all_steps_verified:false"]


def test_intake_routing_pack_rejects_boolean_allowed_value_lookalike() -> None:
    pack = load_pack("intake_routing_v1")
    fields: dict[str, object] = _allow_fields()
    fields["ae_all_steps_verified"] = True

    result = validate_with_pack(form_id="intake-routing-v1", fields=fields, pack=pack)

    assert result["result"]["decision"] == "deny"
    assert result["result"]["reasons"] == [
        "invalid_type:ae_all_steps_verified:expected_string"
    ]


def _ae_verified_evidence() -> dict:
    return {
        "command": "verify-evidence",
        "ok": True,
        "result": build_verification_result(
            verified=True,
            checks=[],
            errors=[],
            execution_id="intake-test",
            bundle_sha256="246a62650406861c13238ad4e72e72c817c21f34f0457faf13e27bfe14a87556",
            evidence_root_sha256="69f3f33c6df9988f6be049ad149ecd501415cec0100a858246e3562c111a6ee5",
        ),
    }


def test_ae_verified_evidence_drives_intake_gate_allow_and_deny() -> None:
    pack = load_pack("intake_routing_v1")
    ae_verified = _ae_verified_evidence()

    allow_fields = derive_intake_fields_from_ae_verification(ae_verified)
    allow_result = validate_with_pack(form_id="intake-routing-v1", fields=allow_fields, pack=pack)

    assert allow_fields["source_sha256"] == ae_verified["result"]["bundle_sha256"]
    assert allow_fields["ae_all_steps_verified"] == "true"
    assert allow_fields["ae_min_proof_tier"] == "bundle_integrity"
    assert allow_result["result"]["decision"] == "allow"

    ae_insufficient = _ae_verified_evidence()
    ae_insufficient["ok"] = False
    ae_insufficient["result"]["verified"] = False
    ae_insufficient["result"]["gate"] = "deny"
    ae_insufficient["result"]["checks"] = [
        {"id": "fixture.failed", "ok": False, "detail": "fixture denial"}
    ]
    ae_insufficient["result"]["errors"] = [
        {"code": "fixture_failed", "path": "/checks/0", "message": "fixture denial"}
    ]
    deny_fields = derive_intake_fields_from_ae_verification(ae_insufficient)
    deny_result = validate_with_pack(form_id="intake-routing-v1", fields=deny_fields, pack=pack)

    assert deny_fields["source_sha256"] == ae_verified["result"]["bundle_sha256"]
    assert deny_fields["ae_min_proof_tier"] == allow_fields["ae_min_proof_tier"]
    assert deny_fields["ae_all_steps_verified"] == "false"
    assert deny_result["result"]["decision"] == "deny"
    assert deny_result["result"]["reasons"] == ["disallowed_value:ae_all_steps_verified:false"]


def test_intake_control_proof_and_mech_gate_pass(tmp_path: Path) -> None:
    report_file = tmp_path / "control_proof_report.json"
    report = run_control_proof(cases_file=CASES_FILE, output_json=report_file, output_md=None, output_kpi_json=None)
    assert report["summary"]["control_status"] == "PASS"
    assert report["summary"]["false_allow"] == 0

    out = run_shadow_mech_flow(
        envelope_path=ENVELOPE_FILE,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_proof_report_path=report_file,
        control_cases_path=CASES_FILE,
    )
    bundle_file = tmp_path / "mech_bound_bundle.json"
    write_json(bundle_file, out["bound_bundle"])
    exit_code, summary_json = run_mech_gate(bundle_path=bundle_file)
    summary = json.loads(summary_json)

    assert exit_code == 0
    assert summary["reason_code"] == "PASS"
    assert summary["observed_pack_id"] == "intake_routing_v1"


def test_intake_false_allow_regression_is_blocked(tmp_path: Path) -> None:
    cases_file = tmp_path / "false_allow_cases.json"
    cases_payload = {
        "pack_id": "intake_routing_v1",
        "form_id": "intake-routing-v1",
        "cases": [
            {
                "id": "INTAKE_FALSE_ALLOW",
                "title": "Intentional false allow regression fixture",
                "fields": _allow_fields(),
                "expected_decision": "deny",
                "expected_reasons": [],
            }
        ],
    }
    cases_file.write_text(json.dumps(cases_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report_file = tmp_path / "control_proof_report.json"
    report = run_control_proof(cases_file=cases_file, output_json=report_file, output_md=None, output_kpi_json=None)
    assert report["summary"]["false_allow"] == 1

    out = run_shadow_mech_flow(
        envelope_path=ENVELOPE_FILE,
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

    assert exit_code == EXIT_FAIL_BINDING
    assert summary["reason_code"] == "FAIL_BINDING"
