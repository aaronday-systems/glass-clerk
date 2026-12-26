from __future__ import annotations

import json
from pathlib import Path

import pytest

from glass_clerk.worked_example import (
    SCENARIO_ID,
    default_worked_example_envelope,
    run_worked_example_global_vendor_onboarding,
)


def test_worked_example_global_vendor_onboarding_emits_expected_artifacts(tmp_path: Path) -> None:
    summary = run_worked_example_global_vendor_onboarding(output_dir=tmp_path)
    assert summary["scenario_id"] == SCENARIO_ID
    assert summary["pre_action"]["mech_decision"] == "allow"
    assert summary["action_wrapper"]["status"] == "succeeded"
    assert summary["mech_gate"]["reason_code"] == "PASS"
    assert summary["verification"]["gate"] == "allow"
    assert summary["global_posture"]["base_scope"] == "global"
    assert summary["global_posture"]["regional_overlays"] == ["AU", "US"]

    expected_files = [
        "input_envelope.json",
        "control_proof_report.json",
        "control_proof_report.md",
        "kpi_dashboard.json",
        "mech_pre_action_result.json",
        "decision_receipt.json",
        "action_wrapper_result.json",
        "verification_result.json",
        "mech_bound_bundle.json",
        "mech_gate_summary.json",
        "worked_example_summary.json",
        "worked_example_summary.md",
    ]
    for name in expected_files:
        assert (tmp_path / name).exists()
    assert summary["artifacts_dir"] == "."
    assert summary["control_proof"]["path"] == "control_proof_report.json"
    assert summary["verification"]["bundle_sha256"] is None
    assert len(summary["bound_bundle"]["bundle_sha256"]) == 64


def test_packaged_worked_example_envelope_matches_repo_demo() -> None:
    repo_demo = (
        Path(__file__).resolve().parents[1]
        / "demo"
        / "mech_task_envelope_vendor_onboarding_b_global_v1_worked_example.json"
    )
    assert json.loads(default_worked_example_envelope().read_text(encoding="utf-8")) == json.loads(
        repo_demo.read_text(encoding="utf-8")
    )


def test_worked_example_fails_if_internal_mech_gate_denies(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(
        "glass_clerk.worked_example.run_mech_gate",
        lambda **_: (6, '{"reason_code":"FAIL_BINDING","side_effect_authorized":false}'),
    )

    with pytest.raises(ValueError, match="MECH gate did not authorize"):
        run_worked_example_global_vendor_onboarding(output_dir=tmp_path)


def test_worked_example_summary_markdown_is_legible_to_nontechnical_reader(tmp_path: Path) -> None:
    run_worked_example_global_vendor_onboarding(output_dir=tmp_path)
    text = (tmp_path / "worked_example_summary.md").read_text(encoding="utf-8")
    assert "What this scenario is" in text
    assert "Why this is global-base first and not regional-only" in text
    assert "The side effect is a deterministic placeholder command" in text
    assert "global-base-first" in text
    assert "AU-first" not in text


def test_worked_example_summary_json_is_stable_shape(tmp_path: Path) -> None:
    run_worked_example_global_vendor_onboarding(output_dir=tmp_path)
    summary_path = tmp_path / "worked_example_summary.json"
    raw = summary_path.read_text(encoding="utf-8")
    summary = json.loads(raw)
    assert summary["spec"] == "glass_clerk_worked_example_global_vendor_onboarding_v1"
    assert raw.startswith('{\n  "action_wrapper":')
    assert summary["global_posture"]["base_scope"] == "global"
    assert summary["global_posture"]["regional_overlays"] == ["AU", "US"]
    assert str(tmp_path) not in raw


def test_worked_example_portable_artifact_paths_are_relative(tmp_path: Path) -> None:
    run_worked_example_global_vendor_onboarding(output_dir=tmp_path)
    mech_gate = json.loads((tmp_path / "mech_gate_summary.json").read_text(encoding="utf-8"))
    bound_bundle = json.loads((tmp_path / "mech_bound_bundle.json").read_text(encoding="utf-8"))

    assert mech_gate["bundle_path"] == "mech_bound_bundle.json"
    assert bound_bundle["control_proof"]["source_name"] == "control_proof_report.json"
    assert bound_bundle["control_proof"]["cases_source_name"] == "control_cases_vendor_onboarding_b_global_v1.json"
    assert bound_bundle["envelope"]["source_name"] == "input_envelope.json"
    raw = (tmp_path / "mech_bound_bundle.json").read_text(encoding="utf-8")
    assert str(tmp_path) not in raw
    assert "/Users/" not in raw


# This byte comparison includes the resolved /bin/echo path and its derived
# hashes. On merged-/usr Linux it resolves to /usr/bin/echo instead.
@pytest.mark.macos
def test_tracked_worked_example_is_fresh_from_canonical_generator(tmp_path: Path) -> None:
    generated = tmp_path / "generated"
    run_worked_example_global_vendor_onboarding(output_dir=generated)
    tracked = Path(__file__).resolve().parents[1] / "artifacts" / "worked_examples" / SCENARIO_ID

    for generated_path in sorted(path for path in generated.iterdir() if path.is_file()):
        tracked_path = tracked / generated_path.name
        assert tracked_path.exists()
        if generated_path.name == "mech_bound_bundle.json":
            generated_payload = json.loads(generated_path.read_text(encoding="utf-8"))
            tracked_payload = json.loads(tracked_path.read_text(encoding="utf-8"))
            generated_payload["metadata"] = {}
            tracked_payload["metadata"] = {}
            generated_payload["bundle_sha256"] = None
            tracked_payload["bundle_sha256"] = None
            assert generated_payload == tracked_payload
        elif generated_path.name == "mech_gate_summary.json":
            generated_payload = json.loads(generated_path.read_text(encoding="utf-8"))
            tracked_payload = json.loads(tracked_path.read_text(encoding="utf-8"))
            generated_payload["observed_bundle_sha256"] = None
            tracked_payload["observed_bundle_sha256"] = None
            assert generated_payload == tracked_payload
        elif generated_path.name == "worked_example_summary.json":
            generated_payload = json.loads(generated_path.read_text(encoding="utf-8"))
            tracked_payload = json.loads(tracked_path.read_text(encoding="utf-8"))
            generated_payload["bound_bundle"]["bundle_sha256"] = None
            tracked_payload["bound_bundle"]["bundle_sha256"] = None
            assert generated_payload == tracked_payload
        else:
            assert generated_path.read_bytes() == tracked_path.read_bytes()
