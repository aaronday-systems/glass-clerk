from __future__ import annotations

import hashlib
import shlex
import sys
from pathlib import Path

import pytest

from glass_clerk.mech_integration import build_verification_result_bridge, run_action_wrapper
from glass_clerk.strict_json import load_object


def test_deny_all_blocks_even_an_exactly_allowlisted_command(tmp_path: Path) -> None:
    marker = tmp_path / "invoked"
    argv = [sys.executable, "-c", f"from pathlib import Path; Path({str(marker)!r}).touch()"]
    result = run_action_wrapper(pre_action_result={"mech_decision": "allow"},
        action_command=shlex.join(argv), timeout_s=5, enforce_blocking=True,
        command_policy_id="deny_all", allowed_command_prefixes=[argv])
    assert result["status"] == "blocked"
    assert result["details"]["error_code"] == "blocked_by_policy"
    assert result["details"]["executed"] is False
    assert not marker.exists()


@pytest.mark.parametrize("size", [65536, 65537])
def test_output_evidence_hashes_full_stream_and_marks_only_actual_truncation(size: int) -> None:
    argv = [sys.executable, "-c", f"import sys; sys.stdout.buffer.write(b'x' * {size}); sys.stderr.buffer.write(b'warning')"]
    result = run_action_wrapper(pre_action_result={"mech_decision": "allow"},
        action_command=shlex.join(argv), timeout_s=5, enforce_blocking=True,
        allowed_command_prefixes=[argv], unsafe_capture_output_text=True)
    assert result["status"] == "succeeded"
    details = result["details"]
    assert details["stdout_bytes"] == size
    assert details["stdout_sha256"] == hashlib.sha256(b"x" * size).hexdigest()
    assert details["stdout"] == "x" * 65536
    assert details["stdout_truncated"] is (size > 65536)
    assert details["stderr_bytes"] == 7
    assert details["stderr_sha256"] == hashlib.sha256(b"warning").hexdigest()
    assert details["stderr"] == "warning"
    assert details["stderr_truncated"] is False


def test_timeout_evidence_has_no_success_exit_code() -> None:
    argv = [sys.executable, "-c", "import time; time.sleep(5)"]
    result = run_action_wrapper(pre_action_result={"mech_decision": "allow"},
        action_command=shlex.join(argv), timeout_s=1, enforce_blocking=True, allowed_command_prefixes=[argv])
    assert result["status"] == "timed_out"
    assert result["details"]["error_code"] == "timeout"
    assert result["details"]["exit_code"] is None
    assert result["details"]["succeeded"] is False


def test_verification_requires_resolved_executable_for_requested_action() -> None:
    root = Path(__file__).resolve().parents[1]
    bundle = load_object(root / "artifacts/mech_bound_bundle.json")
    wrapper = {"status": "succeeded", "details": {
        "command": ["tool"], "exit_code": 0, "resolved_executable_path": "/example/tool",
    }}
    inputs = dict(task_envelope=bundle["envelope"]["payload"], pre_action_result=bundle["pre_action"]["payload"],
        decision_receipt=bundle["receipt"]["payload"], control_proof_report=bundle["control_proof"]["payload"],
        control_cases_payload=load_object(root / "demo/control_cases_vendor_onboarding_b_global_v1.json"),
        action_wrapper_result=wrapper)
    assert build_verification_result_bridge(**inputs)["verified"] is True
    wrapper["details"]["resolved_executable_path"] = None
    result = build_verification_result_bridge(**inputs)
    assert result["verified"] is False
    assert [error["code"] for error in result["errors"]] == ["resolved_executable_missing"]
