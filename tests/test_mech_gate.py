from __future__ import annotations

import json
import shlex
import sys
import hashlib
from pathlib import Path

from glass_clerk.control_proof import run_control_proof
from glass_clerk.mech_gate import (
    EXIT_FAIL_ARTIFACT_INVALID,
    EXIT_FAIL_ARTIFACT_MISSING,
    EXIT_FAIL_BINDING,
    EXIT_FAIL_CONTROL_STATUS,
    EXIT_FAIL_EXECUTION,
    EXIT_FAIL_FALSE_ALLOW,
    EXIT_PASS,
    run_mech_gate,
)
from glass_clerk.mech_integration import run_shadow_mech_flow, write_json


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _demo_envelope() -> Path:
    return _repo_root() / "demo" / "mech_task_envelope_vendor_onboarding_b_global_v1.json"


def _demo_cases() -> Path:
    return _repo_root() / "demo" / "control_cases_vendor_onboarding_b_global_v1.json"


def _write_control_report(path: Path, *, false_allow: int = 0, control_status: str = "PASS") -> None:
    payload = run_control_proof(
        cases_file=_demo_cases(),
        output_json=None,
        output_md=None,
        output_kpi_json=None,
    )
    payload["summary"]["control_status"] = control_status
    payload["summary"]["false_allow"] = false_allow
    write_json(path, payload)


def _write_bound_bundle(
    tmp_path: Path,
    *,
    action_command: str = "",
    allowed_commands: list[list[str]] | None = None,
) -> Path:
    control_report = tmp_path / "control_proof_report.json"
    _write_control_report(control_report)
    out = run_shadow_mech_flow(
        envelope_path=_demo_envelope(),
        action_command=action_command,
        action_timeout_s=5,
        enforce_blocking=bool(action_command),
        allowed_command_prefixes=allowed_commands,
        require_control_proof_artifact=bool(action_command),
        control_proof_report_path=control_report,
        control_cases_path=_demo_cases(),
    )
    bundle_path = tmp_path / "mech_bound_bundle.json"
    write_json(bundle_path, out["bound_bundle"])
    return bundle_path


def _bundle_hash(payload: dict[str, object]) -> str:
    canonical = json.loads(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    canonical.pop("bundle_sha256", None)
    return hashlib.sha256(
        json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _trusted_action_result(bundle: Path, tmp_path: Path) -> Path:
    payload = json.loads(bundle.read_text(encoding="utf-8"))["action_wrapper"]["payload"]
    result = tmp_path / "trusted_action_wrapper_result.json"
    write_json(result, payload)
    return result


def test_gate_exit_codes_remain_compatible_with_process_callers() -> None:
    assert EXIT_PASS == 0
    assert EXIT_FAIL_FALSE_ALLOW == 2
    assert EXIT_FAIL_CONTROL_STATUS == 3
    assert EXIT_FAIL_ARTIFACT_MISSING == 4
    assert EXIT_FAIL_ARTIFACT_INVALID == 5
    assert EXIT_FAIL_BINDING == 6
    assert EXIT_FAIL_EXECUTION == 7


def test_mech_gate_pass_case(tmp_path: Path) -> None:
    bundle = _write_bound_bundle(tmp_path)
    exit_code, summary_json = run_mech_gate(bundle_path=bundle)
    summary = json.loads(summary_json)
    assert exit_code == EXIT_PASS
    assert summary["mech_spec"] == "glass_clerk_mech_gate_v2"
    assert summary["gate_scope"] == "side_effect_authority"
    assert summary["gate_decision"] == "PASS"
    assert summary["reason_code"] == "PASS"
    assert summary["observed_false_allow"] == 0
    assert summary["observed_control_status"] == "PASS"
    assert summary["observed_pack_id"] == "vendor_onboarding_b_global_v1"
    assert summary["observed_verified"] is True
    assert summary["artifact_verified"] is True
    assert summary["authorization_decision"] == "allow"
    assert summary["side_effect_authorized"] is False


def test_mech_gate_successful_bound_action_is_the_only_authority_pass(tmp_path: Path) -> None:
    action_command = shlex.join([sys.executable, "-c", "raise SystemExit(0)"])
    bundle = _write_bound_bundle(
        tmp_path,
        action_command=action_command,
        allowed_commands=[[sys.executable, "-c", "raise SystemExit(0)"]],
    )
    exit_code, summary_json = run_mech_gate(
        bundle_path=bundle,
        trusted_allowed_commands=[[sys.executable, "-c", "raise SystemExit(0)"]],
        trusted_envelope_path=_demo_envelope(),
        trusted_action_result_path=_trusted_action_result(bundle, tmp_path),
    )
    summary = json.loads(summary_json)

    assert exit_code == EXIT_PASS
    assert summary["artifact_verified"] is True
    assert summary["authorization_decision"] == "allow"
    assert summary["side_effect_authorized"] is True


def test_mech_gate_passes_verified_denial_bundle_without_granting_permission(tmp_path: Path) -> None:
    envelope_payload = json.loads(_demo_envelope().read_text(encoding="utf-8"))
    envelope_payload["task_id"] = "TASK-DENY-001"
    envelope_payload["fields"]["billing_email"] = "not-an-email"
    envelope = tmp_path / "deny_envelope.json"
    envelope.write_text(json.dumps(envelope_payload, sort_keys=True), encoding="utf-8")

    control_report = tmp_path / "control_proof_report.json"
    _write_control_report(control_report)
    out = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_proof_report_path=control_report,
        control_cases_path=_demo_cases(),
    )
    bundle = tmp_path / "mech_bound_bundle.json"
    write_json(bundle, out["bound_bundle"])

    exit_code, summary_json = run_mech_gate(bundle_path=bundle)
    summary = json.loads(summary_json)

    assert out["pre_action_result"]["mech_decision"] == "deny"
    assert out["verification_result"]["verified"] is True
    assert exit_code == EXIT_PASS
    assert summary["gate_scope"] == "side_effect_authority"
    assert summary["gate_decision"] == "PASS"
    assert summary["artifact_verified"] is True
    assert summary["authorization_decision"] == "deny"
    assert summary["side_effect_authorized"] is False


def test_mech_gate_rejects_legacy_summary_only_artifact(tmp_path: Path) -> None:
    artifact = tmp_path / "control_proof_report.json"
    _write_control_report(artifact)
    exit_code, summary_json = run_mech_gate(bundle_path=artifact)
    summary = json.loads(summary_json)
    assert exit_code == EXIT_FAIL_BINDING
    assert summary["gate_decision"] == "FAIL"
    assert summary["reason_code"] == "FAIL_BINDING"


def test_mech_gate_fail_missing_bundle(tmp_path: Path) -> None:
    bundle = tmp_path / "does_not_exist.json"
    exit_code, summary_json = run_mech_gate(bundle_path=bundle)
    summary = json.loads(summary_json)
    assert exit_code == EXIT_FAIL_ARTIFACT_MISSING
    assert summary["gate_decision"] == "FAIL"
    assert summary["reason_code"] == "FAIL_ARTIFACT_MISSING"


def test_mech_gate_fail_malformed_bundle(tmp_path: Path) -> None:
    bundle = tmp_path / "mech_bound_bundle.json"
    bundle.write_text("{not-json", encoding="utf-8")
    exit_code, summary_json = run_mech_gate(bundle_path=bundle)
    summary = json.loads(summary_json)
    assert exit_code == EXIT_FAIL_ARTIFACT_INVALID
    assert summary["gate_decision"] == "FAIL"
    assert summary["reason_code"] == "FAIL_ARTIFACT_INVALID"


def test_mech_gate_fail_tampered_bundle(tmp_path: Path) -> None:
    bundle = _write_bound_bundle(tmp_path)
    payload = json.loads(bundle.read_text(encoding="utf-8"))
    payload["verification"]["verified"] = False
    write_json(bundle, payload)
    exit_code, summary_json = run_mech_gate(bundle_path=bundle)
    summary = json.loads(summary_json)
    assert exit_code == EXIT_FAIL_BINDING
    assert summary["gate_decision"] == "FAIL"
    assert summary["reason_code"] == "FAIL_BINDING"


def test_mech_gate_rejects_noncanonical_uppercase_hash(tmp_path: Path) -> None:
    bundle = _write_bound_bundle(tmp_path)
    payload = json.loads(bundle.read_text(encoding="utf-8"))
    payload["envelope"]["sha256"] = payload["envelope"]["sha256"].upper()
    payload["bundle_sha256"] = _bundle_hash(payload)
    write_json(bundle, payload)

    exit_code, summary_json = run_mech_gate(bundle_path=bundle)

    assert exit_code == EXIT_FAIL_BINDING
    assert json.loads(summary_json)["side_effect_authorized"] is False


def test_mech_gate_rejects_duplicated_control_proof_fact_mismatch(tmp_path: Path) -> None:
    bundle = _write_bound_bundle(tmp_path)
    payload = json.loads(bundle.read_text(encoding="utf-8"))
    payload["control_proof"]["false_allow"] = 99
    payload["bundle_sha256"] = None
    payload["bundle_sha256"] = _bundle_hash(payload)
    write_json(bundle, payload)

    exit_code, summary_json = run_mech_gate(bundle_path=bundle)
    summary = json.loads(summary_json)

    assert exit_code == EXIT_FAIL_BINDING
    assert summary["gate_decision"] == "FAIL"
    assert summary["reason_code"] == "FAIL_BINDING"


def test_mech_gate_rejects_unknown_fields_in_every_bound_section(tmp_path: Path) -> None:
    source_bundle = _write_bound_bundle(tmp_path)
    source = json.loads(source_bundle.read_text(encoding="utf-8"))
    for section_name in (
        "envelope",
        "policy",
        "control_proof",
        "pre_action",
        "action_wrapper",
        "receipt",
        "verification",
        "metadata",
    ):
        payload = json.loads(json.dumps(source))
        payload[section_name]["ignored"] = True
        payload["bundle_sha256"] = _bundle_hash(payload)
        candidate = tmp_path / f"unknown-{section_name}.json"
        write_json(candidate, payload)

        exit_code, summary_json = run_mech_gate(bundle_path=candidate)

        assert exit_code == EXIT_FAIL_BINDING
        assert json.loads(summary_json)["side_effect_authorized"] is False


def test_mech_gate_fail_execution_when_action_exits_nonzero(tmp_path: Path) -> None:
    action_command = shlex.join([sys.executable, "-c", "import sys; sys.exit(7)"])
    bundle = _write_bound_bundle(
        tmp_path,
        action_command=action_command,
        allowed_commands=[[sys.executable, "-c", "import sys; sys.exit(7)"]],
    )
    exit_code, summary_json = run_mech_gate(
        bundle_path=bundle,
        trusted_allowed_commands=[[sys.executable, "-c", "import sys; sys.exit(7)"]],
        trusted_envelope_path=_demo_envelope(),
        trusted_action_result_path=_trusted_action_result(bundle, tmp_path),
    )
    summary = json.loads(summary_json)
    assert exit_code == EXIT_FAIL_EXECUTION
    assert summary["gate_decision"] == "FAIL"
    assert summary["reason_code"] == "FAIL_EXECUTION"


def test_mech_gate_classifies_invoke_error_as_execution_failure(tmp_path: Path) -> None:
    executable = tmp_path / "not-executable"
    executable.write_text("not executable", encoding="utf-8")
    bundle = _write_bound_bundle(
        tmp_path,
        action_command=str(executable),
        allowed_commands=[[str(executable)]],
    )
    exit_code, summary_json = run_mech_gate(
        bundle_path=bundle,
        trusted_allowed_commands=[[str(executable)]],
        trusted_envelope_path=_demo_envelope(),
        trusted_action_result_path=_trusted_action_result(bundle, tmp_path),
    )
    summary = json.loads(summary_json)

    assert exit_code == EXIT_FAIL_EXECUTION
    assert summary["artifact_verified"] is True
    assert summary["reason_code"] == "FAIL_EXECUTION"
    assert summary["side_effect_authorized"] is False
