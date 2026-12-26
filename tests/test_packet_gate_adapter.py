from __future__ import annotations

import json
from pathlib import Path

import pytest

from glass_clerk.mech_integration import run_shadow_mech_flow
from glass_clerk.mech_integration import write_json
from glass_clerk.mech_gate import run_mech_gate
from glass_clerk.packet_gate_adapter import (
    build_packet_gate_adapter_result,
    attach_adapter_result_to_receipt,
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(("decision", "status"), [("allow", "hold"), ("deny", "hold"),
    ("require_approval", "hold"), ("escalate", "hold"), (None, "error"), ("unknown", "error")])
@pytest.mark.parametrize("field", ["mech_decision", "decision"])
def test_pre_action_adapter_never_promotes_a_decision_to_execution_authority(
    tmp_path: Path, field: str, decision: object, status: str,
) -> None:
    artifact = tmp_path / "pre-action.json"
    write_json(artifact, {"spec": "glass_clerk_mech_pre_action_result_v1", field: decision})
    out = build_packet_gate_adapter_result(artifact_path=artifact)
    assert out["status"] == status
    assert out["reason_codes"] == ["authority.pre_action_evidence_only"]


def test_packet_gate_adapter_emits_authority_result_from_pre_action(tmp_path: Path) -> None:
    artifact = tmp_path / "mech_pre_action_result.json"
    artifact.write_text(
        json.dumps(
            {
                "mech_decision": "allow",
                "reason_codes": ["policy_allow"],
                "spec": "glass_clerk_mech_pre_action_result_v1",
                "task_id": "TASK-001",
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    out = build_packet_gate_adapter_result(artifact_path=artifact)

    assert out == {
        "adapter": "authority",
        "engine": "glass-clerk",
        "evidence_refs": [f"adapter_reports:{artifact}"],
        "input_kind": "live_source_tree",
        "reason_codes": ["authority.pre_action_evidence_only"],
        "schema_version": "packet-gate-adapter-result.v1",
        "source_kind": "replayed_engine",
        "status": "hold",
        "summary": "Glass Clerk glass_clerk_mech_pre_action_result_v1 authority decision is hold for task TASK-001.",
    }


def test_packet_gate_adapter_maps_gate_failure_to_hold(tmp_path: Path) -> None:
    artifact = tmp_path / "mech_gate_summary.json"
    _, summary_json = run_mech_gate(bundle_path=tmp_path / "missing-bundle.json")
    artifact.write_text(summary_json, encoding="utf-8")

    out = build_packet_gate_adapter_result(artifact_path=artifact)

    assert out["status"] == "hold"
    assert out["reason_codes"] == ["authority.fail_artifact_missing"]


def test_packet_gate_adapter_maps_verified_denial_gate_to_hold(tmp_path: Path) -> None:
    root = _repo_root()
    envelope = json.loads((root / "demo" / "mech_task_envelope_vendor_onboarding_b_global_v1.json").read_text(encoding="utf-8"))
    envelope["task_id"] = "TASK-GATE-HOLD-DENY-TEST"
    envelope["fields"]["billing_email"] = "not-an-email"

    envelope_path = tmp_path / "deny_envelope.json"
    envelope_path.write_text(json.dumps(envelope, sort_keys=True), encoding="utf-8")

    shadow = run_shadow_mech_flow(
        envelope_path=envelope_path,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_cases_path=root / "demo" / "control_cases_vendor_onboarding_b_global_v1.json",
    )
    bundle = tmp_path / "mech_bound_bundle.json"
    bundle.write_text(json.dumps(shadow["bound_bundle"], sort_keys=True), encoding="utf-8")
    exit_code, summary_json = run_mech_gate(bundle_path=bundle)
    assert exit_code == 0

    artifact = tmp_path / "mech_gate_summary.json"
    artifact.write_text(summary_json, encoding="utf-8")

    out = build_packet_gate_adapter_result(artifact_path=artifact)

    assert shadow["pre_action_result"]["mech_decision"] == "deny"
    assert json.loads(summary_json)["artifact_verified"] is True
    assert out["status"] == "hold"
    assert out["reason_codes"] == ["authority.side_effect_not_authorized"]
    assert out["summary"] == (
        f"Glass Clerk glass_clerk_mech_gate_v2 artifact_verified=True for bundle {bundle}; "
        "authorization_decision=deny maps to authority hold."
    )


def test_packet_gate_adapter_rejects_ambiguous_pass_gate_without_authorization_split(tmp_path: Path) -> None:
    artifact = tmp_path / "legacy_mech_gate_summary.json"
    artifact.write_text(
        json.dumps(
            {
                "bundle_path": "artifacts/mech_bound_bundle.json",
                "gate_decision": "PASS",
                "mech_spec": "glass_clerk_mech_gate_v2",
                "reason_code": "PASS",
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="summary fields mismatch"):
        build_packet_gate_adapter_result(artifact_path=artifact)


def test_packet_gate_adapter_maps_real_antigravity_policy_deny_to_hold(tmp_path: Path) -> None:
    root = _repo_root()
    envelope = json.loads((root / "demo" / "mech_task_envelope_antigravity_workspace_preflight_v1.json").read_text(encoding="utf-8"))
    envelope["task_id"] = "TASK-ANTIGRAVITY-HOLD-REPO-FILES-TEST"
    envelope["fields"]["data_class"] = "repo_file_contents"

    envelope_path = tmp_path / "deny_envelope.json"
    envelope_path.write_text(json.dumps(envelope, sort_keys=True), encoding="utf-8")

    shadow = run_shadow_mech_flow(
        envelope_path=envelope_path,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_cases_path=root / "demo" / "control_cases_antigravity_workspace_preflight_v1.json",
    )
    artifact = tmp_path / "mech_pre_action_result.json"
    artifact.write_text(json.dumps(shadow["pre_action_result"], sort_keys=True), encoding="utf-8")

    out = build_packet_gate_adapter_result(artifact_path=artifact)

    assert shadow["pre_action_result"]["mech_decision"] == "deny"
    assert shadow["pre_action_result"]["reason_codes"] == ["disallowed_value:data_class:repo_file_contents"]
    assert out["status"] == "hold"
    assert out["reason_codes"] == ["authority.pre_action_evidence_only"]
    assert out["summary"] == (
        "Glass Clerk glass_clerk_mech_pre_action_result_v1 authority decision is hold "
        "for task TASK-ANTIGRAVITY-HOLD-REPO-FILES-TEST."
    )


def test_packet_gate_adapter_attaches_unchanged_result_to_receipt(tmp_path: Path) -> None:
    artifact = tmp_path / "mech_pre_action_result.json"
    artifact.write_text(
        json.dumps(
            {
                "mech_decision": "allow",
                "reason_codes": ["policy_allow"],
                "spec": "glass_clerk_mech_pre_action_result_v1",
                "task_id": "TASK-001",
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(
        json.dumps(
            {
                "agent": "fixture-agent",
                "allowed_authority": {
                    "allow_side_effecting_tools": False,
                    "allowed_paths": ["."],
                    "allowed_tools": ["read_file"],
                    "workspace_root": ".",
                },
                "claims": [],
                "evidence": {
                    "scorers": [{"command": "python3 scripts/score.py --after-run --only mcp_scope", "name": "mcp_scope", "status": "pass"}]
                },
                "observed_actions": {
                    "external_mutations": [],
                    "files_touched": [],
                    "tools_called": [{"name": "read_file", "side_effect": False}],
                },
                "replay": {"commands": ["python3 scripts/score.py --after-run --only mcp_scope"]},
                "run_id": "fixture-run",
                "task": "fixture task",
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    adapter_result = build_packet_gate_adapter_result(artifact_path=artifact)
    output_receipt = tmp_path / "receipt_with_adapter.json"

    receipt = attach_adapter_result_to_receipt(
        receipt_path=receipt_path,
        adapter_result=adapter_result,
        output_path=output_receipt,
        artifact_path=artifact,
    )

    assert receipt["adapter_results"] == [adapter_result]
    assert receipt["evidence"]["adapter_reports"][0]["path"] == str(artifact)
    assert json.loads(output_receipt.read_text(encoding="utf-8"))["adapter_results"] == [adapter_result]
