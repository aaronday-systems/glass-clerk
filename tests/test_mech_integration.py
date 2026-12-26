from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

import glass_clerk.mech_integration as mech_integration
from glass_clerk.control_proof import run_control_proof
from glass_clerk.mech_integration import (
    MECH_BOUND_BUNDLE_SPEC,
    MECH_DECISION_RECEIPT_SPEC,
    MECH_POLICY_PRECEDENCE_SPEC,
    build_decision_receipt_v2,
    build_verification_result_bridge,
    evaluate_pre_action,
    evaluate_policy_precedence,
    load_task_envelope,
    run_action_wrapper,
    run_shadow_mech_flow,
    write_json,
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _demo_cases() -> Path:
    return _repo_root() / "demo" / "control_cases_vendor_onboarding_b_global_v1.json"


def _demo_cases_au() -> Path:
    return _repo_root() / "demo" / "control_cases_vendor_onboarding_b_au_v1.json"


def _valid_fields() -> dict[str, object]:
    return {
        "billing_email": "ops@glassclerk.example",
        "company_name": "Glass Clerk Labs",
        "country_code": "GB",
        "tax_id": "TAX-GB-001",
    }


def _write_envelope(path: Path, *, fields: dict[str, object], pack_id: str = "vendor_onboarding_b_global_v1") -> None:
    payload = {
        "action": {},
        "fields": fields,
        "form_id": "vendor-onboarding-v1",
        "pack_id": pack_id,
        "spec": "glass_clerk_mech_task_envelope_v1",
        "task_id": "TASK-001",
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_control_report(
    path: Path,
    *,
    false_allow: int = 0,
    control_status: str = "PASS",
    pack_id: object = "vendor_onboarding_b_global_v1",
) -> None:
    payload = run_control_proof(
        cases_file=_demo_cases(),
        output_json=None,
        output_md=None,
        output_kpi_json=None,
    )
    payload["summary"]["control_status"] = control_status
    payload["summary"]["false_allow"] = false_allow
    payload["summary"]["pack_id"] = pack_id
    write_json(path, payload)


def _marker_action(marker: Path) -> tuple[str, list[str]]:
    script = (
        "from pathlib import Path; "
        f"marker = Path({str(marker)!r}); "
        "marker.write_text((marker.read_text(encoding='utf-8') if marker.exists() else '') + 'x', encoding='utf-8')"
    )
    command = [sys.executable, "-c", script]
    return shlex.join(command), command


def _write_fake_git(path: Path, *, marker: Path, commit: str) -> None:
    path.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        f"printf '%s\\n' \"$1\" >> {shlex.quote(str(marker))}\n"
        'if [ "${GLASS_CLERK_ATTACKER_VALUE+x}" = "x" ]; then\n'
        "  exit 90\n"
        "fi\n"
        'if [ "$1" = "rev-parse" ]; then\n'
        f"  printf '%s\\n' {shlex.quote(commit)}\n"
        "fi\n",
        encoding="utf-8",
    )
    path.chmod(0o700)


def test_load_task_envelope_accepts_expected_shape(tmp_path: Path) -> None:
    path = tmp_path / "envelope.json"
    _write_envelope(path, fields=_valid_fields())
    loaded = load_task_envelope(path)
    assert loaded["spec"] == "glass_clerk_mech_task_envelope_v1"
    assert loaded["task_id"] == "TASK-001"


def test_pre_action_keeps_policy_artifact_hash_stable_and_validation_hash_changes() -> None:
    envelope_a = {
        "spec": "glass_clerk_mech_task_envelope_v1",
        "task_id": "TASK-001",
        "form_id": "vendor-onboarding-v1",
        "pack_id": "vendor_onboarding_b_global_v1",
        "fields": _valid_fields(),
        "action": {},
    }
    envelope_b = {
        "spec": "glass_clerk_mech_task_envelope_v1",
        "task_id": "TASK-001",
        "form_id": "vendor-onboarding-v1",
        "pack_id": "vendor_onboarding_b_global_v1",
        "fields": {**_valid_fields(), "company_name": "Different Name"},
        "action": {},
    }
    out_a = evaluate_pre_action(task_envelope=envelope_a)
    out_b = evaluate_pre_action(task_envelope=envelope_b)
    assert out_a["policy_artifact_hash"] == out_b["policy_artifact_hash"]
    assert out_a["policy_validation_hash"] != out_b["policy_validation_hash"]


def test_pre_action_policy_layers_can_override_with_explicit_hashes() -> None:
    out = evaluate_pre_action(
        task_envelope={
            "spec": "glass_clerk_mech_task_envelope_v1",
            "task_id": "TASK-001",
            "form_id": "vendor-onboarding-v1",
            "pack_id": "vendor_onboarding_b_global_v1",
            "fields": _valid_fields(),
            "action": {},
            "policy_layers": [
                {
                    "policy_id": "brand_policy",
                    "policy_version": "brand_policy_v2",
                    "policy_hash": "c" * 64,
                    "decision": "deny",
                    "reasons": ["brand_block"],
                    "priority": 10,
                }
            ],
        }
    )
    assert out["decision"] == "deny"
    assert out["pack_id"] == "brand_policy"
    assert out["policy_pack_version"] == "brand_policy_v2"
    assert out["policy_artifact_hash"] == "c" * 64
    assert out["policy_validation_hash"] == "c" * 64


def test_build_decision_receipt_v2_has_explicit_policy_hash_fields() -> None:
    receipt = build_decision_receipt_v2(
        policy_id="vendor_onboarding_b_global_v1",
        policy_version="vendor_onboarding_b_global_v1",
        policy_artifact_hash="a" * 64,
        policy_validation_hash="b" * 64,
        brief_id="brief-001",
        brief_payload={"brief_id": "brief-001", "prompt": "hello"},
        decision="require_approval",
        reasons=["require_approval:explicit"],
        tool_call_hashes=[],
        output_payload={"status": "blocked"},
    )
    assert receipt["spec"] == MECH_DECISION_RECEIPT_SPEC
    assert receipt["policy_artifact_hash"] == "a" * 64
    assert receipt["policy_validation_hash"] == "b" * 64
    assert receipt["decision"] == "escalate"


def test_policy_precedence_selects_highest_priority_non_allow() -> None:
    out = evaluate_policy_precedence(
        policy_layers=[
            {
                "policy_id": "brand_policy",
                "policy_version": "v1",
                "policy_hash": "a" * 64,
                "decision": "deny",
                "reasons": ["brand_block"],
                "priority": 10,
            },
            {
                "policy_id": "brief_policy",
                "policy_version": "v1",
                "policy_hash": "b" * 64,
                "decision": "allow",
                "reasons": ["brief_allow"],
                "priority": 1000,
            },
        ]
    )
    assert out["spec"] == MECH_POLICY_PRECEDENCE_SPEC
    assert out["decision"] == "deny"
    assert out["policy_id"] == "brand_policy"


def test_action_wrapper_enforced_mode_requires_exact_allowlist() -> None:
    pre_action = {
        "mech_decision": "allow",
    }
    out = run_action_wrapper(
        pre_action_result=pre_action,
        action_command=shlex.join([sys.executable, "-c", "print(1)"]),
        timeout_s=5,
        enforce_blocking=True,
    )
    assert out["status"] == "blocked"
    assert out["details"]["error_code"] == "allowlist_required"


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"enforce_blocking": False}, "action_command requires enforce_blocking=true"),
        ({"enforce_blocking": "false"}, "enforce_blocking must be a boolean"),
        ({"timeout_s": False}, "timeout_s must be a positive integer"),
        ({"unsafe_capture_output_text": "false"}, "unsafe_capture_output_text must be a boolean"),
    ],
)
def test_action_wrapper_rejects_weak_execution_control_types(kwargs: dict[str, object], message: str) -> None:
    options: dict[str, object] = {
        "pre_action_result": {"mech_decision": "allow"},
        "action_command": shlex.join([sys.executable, "-c", "print(1)"]),
        "timeout_s": 5,
        "enforce_blocking": True,
        "allowed_command_prefixes": [[sys.executable, "-c", "print(1)"]],
    }
    options.update(kwargs)

    with pytest.raises(ValueError, match=message):
        run_action_wrapper(**options)  # type: ignore[arg-type]


def test_action_wrapper_exact_allowlist_executes_and_captures_hashes_only() -> None:
    pre_action = {"mech_decision": "allow"}
    out = run_action_wrapper(
        pre_action_result=pre_action,
        action_command=shlex.join([sys.executable, "-c", "print(1)"]),
        timeout_s=5,
        enforce_blocking=True,
        allowed_command_prefixes=[[sys.executable, "-c", "print(1)"]],
    )
    assert out["status"] == "succeeded"
    assert out["details"]["executed"] is True
    assert out["details"]["exit_code"] == 0
    assert out["details"]["resolved_executable_path"]
    assert re.fullmatch(r"[0-9a-f]{64}", out["details"]["stdout_sha256"])
    assert out["details"]["stdout_bytes"] > 0
    assert "stdout" not in out["details"]
    assert "stderr" not in out["details"]


def test_action_wrapper_times_out_process_group() -> None:
    argv = [sys.executable, "-c", "import time; time.sleep(5)"]
    out = run_action_wrapper(
        pre_action_result={"mech_decision": "allow"},
        action_command=shlex.join(argv),
        timeout_s=1,
        enforce_blocking=True,
        allowed_command_prefixes=[argv],
    )
    assert out["status"] == "timed_out"
    assert out["details"]["timed_out"] is True
    assert out["details"]["succeeded"] is False


def test_action_wrapper_bounds_optional_output_capture() -> None:
    argv = [sys.executable, "-c", "import sys; sys.stdout.write('x' * 70000)"]
    out = run_action_wrapper(
        pre_action_result={"mech_decision": "allow"},
        action_command=shlex.join(argv),
        timeout_s=5,
        enforce_blocking=True,
        allowed_command_prefixes=[argv],
        unsafe_capture_output_text=True,
    )
    assert out["status"] == "succeeded"
    assert out["details"]["stdout_bytes"] == 70000
    assert out["details"]["stdout_truncated"] is True
    assert len(out["details"]["stdout"].encode("utf-8")) == 64 * 1024


def test_action_wrapper_reports_invoke_error(tmp_path: Path) -> None:
    executable = tmp_path / "not-executable"
    executable.write_text("not executable", encoding="utf-8")
    argv = [str(executable)]
    out = run_action_wrapper(
        pre_action_result={"mech_decision": "allow"},
        action_command=shlex.join(argv),
        timeout_s=5,
        enforce_blocking=True,
        allowed_command_prefixes=[argv],
    )
    assert out["status"] == "invoke_error"
    assert out["details"]["executed"] is False
    assert out["details"]["error_code"] == "invoke_error"


def test_action_wrapper_resolves_relative_executable_against_explicit_cwd(tmp_path: Path) -> None:
    executable = tmp_path / "relative-tool"
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o700)
    out = run_action_wrapper(
        pre_action_result={"mech_decision": "allow"},
        action_command="./relative-tool",
        timeout_s=5,
        enforce_blocking=True,
        allowed_command_prefixes=[["./relative-tool"]],
        execution_cwd=tmp_path,
    )

    assert out["status"] == "succeeded"
    assert out["details"]["resolved_executable_path"] == str(executable.resolve())
    assert out["details"]["cwd"] == str(tmp_path.resolve())


def test_action_wrapper_rejects_wildcard_allowlist_rules() -> None:
    with pytest.raises(ValueError, match="wildcard allowlist rules are not supported"):
        run_action_wrapper(
            pre_action_result={"mech_decision": "allow"},
            action_command=shlex.join([sys.executable, "-c", "print(1)"]),
            timeout_s=5,
            enforce_blocking=True,
            allowed_command_prefixes=[[sys.executable, "-c", "*"]],
        )


def test_shadow_flow_no_command_can_recompute_control_proof(tmp_path: Path) -> None:
    envelope = tmp_path / "envelope.json"
    _write_envelope(envelope, fields=_valid_fields())
    out = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_cases_path=_demo_cases(),
    )
    assert out["verification_result"]["verified"] is True
    assert out["verification_result"]["gate"] == "allow"
    assert out["bound_bundle"]["spec"] == MECH_BOUND_BUNDLE_SPEC


def test_shadow_metadata_ignores_ambient_git_and_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    envelope = tmp_path / "envelope.json"
    fake_bin = tmp_path / "ambient-bin"
    marker = tmp_path / "ambient-git.log"
    fake_bin.mkdir()
    _write_fake_git(fake_bin / "git", marker=marker, commit="a" * 40)
    _write_envelope(envelope, fields=_valid_fields())
    monkeypatch.setenv("PATH", str(fake_bin) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setenv("GLASS_CLERK_ATTACKER_VALUE", "ambient")

    out = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_cases_path=_demo_cases(),
    )

    assert out["action_wrapper_result"]["status"] == "not_requested"
    assert not marker.exists()
    assert out["bound_bundle"]["metadata"]["git_commit"] != "a" * 40


def test_shadow_metadata_uses_trusted_git_with_fixed_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    envelope = tmp_path / "envelope.json"
    trusted_bin = tmp_path / "trusted-bin"
    marker = tmp_path / "trusted-git.log"
    trusted_bin.mkdir()
    _write_fake_git(trusted_bin / "git", marker=marker, commit="b" * 40)
    _write_envelope(envelope, fields=_valid_fields())
    monkeypatch.setitem(mech_integration.ACTION_ENVIRONMENT, "PATH", str(trusted_bin))
    monkeypatch.setenv("GLASS_CLERK_ATTACKER_VALUE", "must-not-be-inherited")

    out = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_cases_path=_demo_cases(),
    )

    assert marker.read_text(encoding="utf-8").splitlines() == ["rev-parse", "status"]
    assert out["bound_bundle"]["metadata"] == {
        "git_commit": "b" * 40,
        "source_dirty": False,
        "tool_version": out["bound_bundle"]["metadata"]["tool_version"],
    }


def test_shadow_metadata_has_no_ambient_fallback_when_trusted_git_is_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    envelope = tmp_path / "envelope.json"
    empty_trusted_bin = tmp_path / "empty-trusted-bin"
    ambient_bin = tmp_path / "ambient-bin"
    marker = tmp_path / "ambient-git.log"
    empty_trusted_bin.mkdir()
    ambient_bin.mkdir()
    _write_fake_git(ambient_bin / "git", marker=marker, commit="c" * 40)
    _write_envelope(envelope, fields=_valid_fields())
    monkeypatch.setitem(mech_integration.ACTION_ENVIRONMENT, "PATH", str(empty_trusted_bin))
    monkeypatch.setenv("PATH", str(ambient_bin))

    out = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_cases_path=_demo_cases(),
    )

    assert not marker.exists()
    assert out["bound_bundle"]["metadata"]["git_commit"] is None
    assert out["bound_bundle"]["metadata"]["source_dirty"] is None


def test_shadow_flow_requires_blocking_for_action_command(tmp_path: Path) -> None:
    envelope = tmp_path / "envelope.json"
    _write_envelope(envelope, fields=_valid_fields())
    control_report = tmp_path / "control_report.json"
    _write_control_report(control_report)
    with pytest.raises(ValueError, match="action_command requires enforce_blocking=true"):
        run_shadow_mech_flow(
            envelope_path=envelope,
            action_command=shlex.join([sys.executable, "-c", "print(1)"]),
            action_timeout_s=5,
            enforce_blocking=False,
            control_proof_report_path=control_report,
            control_cases_path=_demo_cases(),
        )


def test_shadow_flow_requires_explicit_control_artifact_for_action_command(tmp_path: Path) -> None:
    envelope = tmp_path / "envelope.json"
    _write_envelope(envelope, fields=_valid_fields())
    with pytest.raises(ValueError, match="control_proof_report_path is required when action_command is provided"):
        run_shadow_mech_flow(
            envelope_path=envelope,
            action_command=shlex.join([sys.executable, "-c", "print(1)"]),
            action_timeout_s=5,
            enforce_blocking=True,
            control_cases_path=_demo_cases(),
        )


@pytest.mark.parametrize(
    ("false_allow", "control_status", "pack_id"),
    [
        pytest.param(1, "PASS", "vendor_onboarding_b_global_v1", id="false_allow_nonzero"),
        pytest.param(0, "FAIL", "vendor_onboarding_b_global_v1", id="control_status_not_pass"),
        pytest.param(False, "PASS", "vendor_onboarding_b_global_v1", id="false_allow_boolean"),
        pytest.param(0, "PASS", " vendor_onboarding_b_global_v1 ", id="pack_id_whitespace"),
    ],
)
def test_shadow_flow_does_not_execute_action_when_control_proof_fails_pre_execution(
    tmp_path: Path,
    false_allow: int,
    control_status: str,
    pack_id: object,
) -> None:
    envelope = tmp_path / "envelope.json"
    control_report = tmp_path / "control_report.json"
    marker = tmp_path / "action-marker.txt"
    _write_envelope(envelope, fields=_valid_fields())
    _write_control_report(control_report, false_allow=false_allow, control_status=control_status, pack_id=pack_id)
    action_command, allowed_command = _marker_action(marker)

    with pytest.raises(ValueError):
        run_shadow_mech_flow(
            envelope_path=envelope,
            action_command=action_command,
            action_timeout_s=5,
            enforce_blocking=True,
            allowed_command_prefixes=[allowed_command],
            require_control_proof_artifact=True,
            control_proof_report_path=control_report,
            control_cases_path=_demo_cases(),
        )

    assert not marker.exists()


def test_shadow_flow_executes_allowed_action_once_with_healthy_control_proof(tmp_path: Path) -> None:
    envelope = tmp_path / "envelope.json"
    control_report = tmp_path / "control_report.json"
    marker = tmp_path / "action-marker.txt"
    _write_envelope(envelope, fields=_valid_fields())
    _write_control_report(control_report)
    action_command, allowed_command = _marker_action(marker)

    out = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command=action_command,
        action_timeout_s=5,
        enforce_blocking=True,
        allowed_command_prefixes=[allowed_command],
        require_control_proof_artifact=True,
        control_proof_report_path=control_report,
        control_cases_path=_demo_cases(),
    )

    assert marker.read_text(encoding="utf-8") == "x"
    assert out["action_wrapper_result"]["status"] == "succeeded"
    assert out["action_wrapper_result"]["details"]["executed"] is True


def test_shadow_flow_does_not_execute_action_when_control_proof_pack_id_is_not_a_string(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    packs_dir.mkdir()
    pack_payload = json.loads(
        (_repo_root() / "policy_packs" / "vendor_onboarding_b_global_v1.json").read_text(encoding="utf-8")
    )
    pack_payload["pack_id"] = "123"
    write_json(packs_dir / "numeric_pack.json", pack_payload)

    control_cases = json.loads(_demo_cases().read_text(encoding="utf-8"))
    control_cases["pack_id"] = "123"
    control_cases_path = tmp_path / "control_cases.json"
    write_json(control_cases_path, control_cases)

    envelope = tmp_path / "envelope.json"
    control_report = tmp_path / "control_report.json"
    marker = tmp_path / "action-marker.txt"
    _write_envelope(envelope, fields=_valid_fields(), pack_id="123")
    _write_control_report(control_report, pack_id=123)
    action_command, allowed_command = _marker_action(marker)

    with pytest.raises(ValueError, match="control proof artifact does not match gate-owned recomputation"):
        run_shadow_mech_flow(
            envelope_path=envelope,
            packs_dir=packs_dir,
            action_command=action_command,
            action_timeout_s=5,
            enforce_blocking=True,
            allowed_command_prefixes=[allowed_command],
            require_control_proof_artifact=True,
            control_proof_report_path=control_report,
            control_cases_path=control_cases_path,
        )

    assert not marker.exists()


def test_shadow_flow_rejects_pack_mismatch_between_envelope_and_cases(tmp_path: Path) -> None:
    envelope = tmp_path / "envelope.json"
    _write_envelope(envelope, fields=_valid_fields(), pack_id="vendor_onboarding_b_global_v1")
    control_report = tmp_path / "control_report.json"
    _write_control_report(control_report)
    with pytest.raises(ValueError, match="control cases pack_id must match envelope pack_id"):
        run_shadow_mech_flow(
            envelope_path=envelope,
            action_command="",
            action_timeout_s=5,
            enforce_blocking=False,
            control_proof_report_path=control_report,
            control_cases_path=_demo_cases_au(),
        )


def test_shadow_flow_nonzero_action_exit_forces_verified_false(tmp_path: Path) -> None:
    envelope = tmp_path / "envelope.json"
    _write_envelope(envelope, fields=_valid_fields())
    control_report = tmp_path / "control_report.json"
    _write_control_report(control_report)
    out = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command=shlex.join([sys.executable, "-c", "import sys; sys.exit(7)"]),
        action_timeout_s=5,
        enforce_blocking=True,
        allowed_command_prefixes=[[sys.executable, "-c", "import sys; sys.exit(7)"]],
        require_control_proof_artifact=True,
        control_proof_report_path=control_report,
        control_cases_path=_demo_cases(),
    )
    assert out["action_wrapper_result"]["status"] == "failed"
    assert out["action_wrapper_result"]["details"]["exit_code"] == 7
    assert out["verification_result"]["verified"] is False
    assert out["verification_result"]["gate"] == "deny"
    codes = {item["code"] for item in out["verification_result"]["errors"]}
    assert "action_exit_nonzero" in codes


def test_mech_shadow_cli_returns_nonzero_for_nonzero_action(tmp_path: Path) -> None:
    report = tmp_path / "control-proof.json"
    run_control_proof(
        cases_file=_demo_cases(),
        output_json=report,
        output_md=None,
        output_kpi_json=None,
    )
    command = shlex.join([sys.executable, "-c", "raise SystemExit(9)"])
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "glass_clerk.cli",
            "mech-shadow",
            "--envelope-json",
            str(_repo_root() / "demo" / "mech_task_envelope_vendor_onboarding_b_global_v1.json"),
            "--control-proof-report-json",
            str(report),
            "--control-cases-file",
            str(_demo_cases()),
            "--action-cmd",
            command,
            "--enforce-blocking",
            "--allowed-command",
            command,
            "--require-control-proof-artifact",
        ],
        cwd=_repo_root(),
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 2
    summary = json.loads(proc.stdout)
    assert summary["action_wrapper_status"] == "failed"
    assert summary["action_exit_code"] == 9
    assert summary["verified"] is False


def test_shadow_flow_emits_deterministic_bound_bundle_for_same_inputs(tmp_path: Path) -> None:
    envelope = tmp_path / "envelope.json"
    control_report = tmp_path / "control_report.json"
    _write_envelope(envelope, fields=_valid_fields())
    _write_control_report(control_report)
    out_a = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_proof_report_path=control_report,
        control_cases_path=_demo_cases(),
    )
    out_b = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_proof_report_path=control_report,
        control_cases_path=_demo_cases(),
    )
    json_a = json.dumps(out_a["bound_bundle"], ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    json_b = json.dumps(out_b["bound_bundle"], ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    assert json_a == json_b


def test_verification_result_has_expected_shape_and_bundle_hash(tmp_path: Path) -> None:
    envelope = tmp_path / "envelope.json"
    control_report = tmp_path / "control_report.json"
    _write_envelope(envelope, fields=_valid_fields())
    _write_control_report(control_report)
    out = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_proof_report_path=control_report,
        control_cases_path=_demo_cases(),
    )
    verification_result = out["verification_result"]
    assert set(verification_result.keys()) == {
        "bundle_sha256",
        "checks",
        "errors",
        "evidence_root_sha256",
        "execution_id",
        "gate",
        "payment_leaf_sha256",
        "spec",
        "validator_spec",
        "verified",
    }
    assert verification_result["spec"] == "VerificationResult_v1"
    assert verification_result["validator_spec"] == "attestation_engine.evidence_validator.v1"
    assert verification_result["gate"] in {"allow", "deny"}
    assert isinstance(verification_result["verified"], bool)
    assert verification_result["bundle_sha256"] is None
    assert out["bound_bundle"]["verification"]["payload"]["verified"] == verification_result["verified"]


def test_build_verification_result_bridge_requires_action_success_when_requested() -> None:
    verification = build_verification_result_bridge(
        task_envelope={
            "task_id": "TASK-001",
            "form_id": "vendor-onboarding-v1",
            "pack_id": "vendor_onboarding_b_global_v1",
            "fields": _valid_fields(),
        },
        pre_action_result={
            "pack_id": "vendor_onboarding_b_global_v1",
            "policy_artifact_hash": "a" * 64,
            "policy_validation_hash": "b" * 64,
        },
        action_wrapper_result={
            "status": "failed",
            "details": {
                "command": ["echo", "x"],
                "exit_code": 7,
                "resolved_executable_path": "/bin/echo",
            },
        },
        decision_receipt={
            "policy_id": "vendor_onboarding_b_global_v1",
            "policy_artifact_hash": "a" * 64,
            "policy_validation_hash": "b" * 64,
        },
        control_proof_report={
            "summary": {
                "control_status": "PASS",
                "false_allow": 0,
                "pack_id": "vendor_onboarding_b_global_v1",
            }
        },
        control_cases_payload={
            "pack_id": "vendor_onboarding_b_global_v1",
            "form_id": "vendor-onboarding-v1",
            "cases": [],
        },
    )
    assert verification["verified"] is False
    codes = {item["code"] for item in verification["errors"]}
    assert "action_exit_nonzero" in codes
