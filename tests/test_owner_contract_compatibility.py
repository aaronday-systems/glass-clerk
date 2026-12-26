from __future__ import annotations

import json
from pathlib import Path

from glass_clerk.control_proof import run_control_proof
from glass_clerk.mech_gate import run_mech_gate
from glass_clerk.mech_integration import run_shadow_mech_flow, write_json
from glass_clerk.strict_json import load_object


ROOT = Path(__file__).resolve().parents[1]


def test_tracked_root_mech_specimen_matches_canonical_generators(tmp_path: Path) -> None:
    cases = ROOT / "demo" / "control_cases_vendor_onboarding_b_global_v1.json"
    envelope = ROOT / "demo" / "mech_task_envelope_vendor_onboarding_b_global_v1.json"
    generated_report = tmp_path / "control_proof_report.json"
    generated_report_md = tmp_path / "control_proof_report.md"
    run_control_proof(
        cases_file=cases,
        output_json=generated_report,
        output_md=generated_report_md,
        output_kpi_json=None,
    )
    shadow = run_shadow_mech_flow(envelope_path=envelope, control_cases_path=cases)
    generated_bundle = tmp_path / "mech_bound_bundle.json"
    write_json(generated_bundle, shadow["bound_bundle"])
    exit_code, gate_json = run_mech_gate(bundle_path=generated_bundle)
    assert exit_code == 0

    assert load_object(generated_report) == load_object(ROOT / "artifacts" / "control_proof_report.json")
    assert generated_report_md.read_bytes() == (ROOT / "artifacts" / "control_proof_report.md").read_bytes()
    assert shadow["pre_action_result"] == load_object(ROOT / "artifacts" / "mech_pre_action_result.json")
    assert shadow["verification_result"] == load_object(ROOT / "artifacts" / "mech_verification_result.json")

    observed_bundle = load_object(generated_bundle)
    tracked_bundle = load_object(ROOT / "artifacts" / "mech_bound_bundle.json")
    for value in (observed_bundle, tracked_bundle):
        value["metadata"] = {}
        value["bundle_sha256"] = None
    assert observed_bundle == tracked_bundle

    observed_gate = json.loads(gate_json)
    tracked_gate = load_object(ROOT / "artifacts" / "mech_gate_summary.json")
    assert tracked_gate["bundle_path"] == "mech_bound_bundle.json"
    assert not Path(str(tracked_gate["bundle_path"])).is_absolute()
    observed_gate["bundle_path"] = Path(str(observed_gate["bundle_path"])).name
    for value in (observed_gate, tracked_gate):
        value["observed_bundle_sha256"] = None
    assert observed_gate == tracked_gate
