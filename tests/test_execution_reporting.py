"""Effects and evidence errors must never be reported as the same outcome."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

import pytest

from glass_clerk import cli, mech_integration as mech
from glass_clerk.control_proof import run_control_proof


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def command(tmp_path):
    report = tmp_path / "control.json"
    run_control_proof(
        cases_file=ROOT / "demo/control_cases_vendor_onboarding_b_global_v1.json",
        output_json=report, output_md=None, output_kpi_json=None,
    )
    effect = tmp_path / "effect.txt"
    argv = [sys.executable, "-c", f"from pathlib import Path; Path({str(effect)!r}).open('a').write('effect\\n')"]
    args = ["mech-shadow", "--envelope-json", str(ROOT / "demo/mech_task_envelope_vendor_onboarding_b_global_v1.json"),
            "--action-cmd", shlex.join(argv), "--allowed-command", shlex.join(argv), "--enforce-blocking",
            "--control-proof-report-json", str(report),
            "--output-action-wrapper-json", str(tmp_path / "action.json")]
    return args, effect


def _run(args):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "bin/glass-clerk"), *args], cwd=ROOT,
        env=dict(os.environ, PYTHONPATH=str(ROOT / "src")), capture_output=True, text=True, timeout=20,
    )
    return proc.returncode, json.loads(proc.stdout)


@pytest.mark.parametrize("bad_destination", ["parent_is_file", "target_is_directory", "same_output"])
def test_bad_output_is_rejected_before_any_effect_even_on_retry(command, tmp_path, bad_destination):
    args, effect = command
    if bad_destination == "parent_is_file":
        blocker = tmp_path / "not-a-directory"
        blocker.write_text("preserve me")
        destination = blocker / "pre.json"
    elif bad_destination == "target_is_directory":
        destination = tmp_path
    else:
        destination = tmp_path / "action.json"
    for _ in range(2):
        code, result = _run([*args, "--output-pre-action-json", str(destination)])
        assert code == cli.CLI_EXIT_INVALID_INPUT
        assert result["reason_code"] == "INVALID_INPUT"
        assert "before execution" in result["error_message"]
        assert not effect.exists()
        assert not (tmp_path / "action.json").exists()


def test_success_still_saves_readable_action_and_bundle(command, tmp_path):
    args, effect = command
    code, result = _run([*args, "--output-bound-bundle-json", str(tmp_path / "bundle.json")])
    assert code == 0
    assert result["action_wrapper_status"] == "succeeded"
    assert effect.read_text() == "effect\n"
    action = json.loads((tmp_path / "action.json").read_text())
    bundle = json.loads((tmp_path / "bundle.json").read_text())
    assert action["details"]["executed"] is True
    assert bundle["action_wrapper"]["payload"] == action


@pytest.mark.parametrize("failure_phase", ["evidence_build", "action_write", "derived_write"])
def test_reporting_failure_keeps_completed_outcome_and_never_reruns(command, tmp_path, monkeypatch, capsys, failure_phase):
    args, effect = command
    pre = tmp_path / "pre.json"
    if failure_phase == "evidence_build":
        def fail_verification(**kwargs):
            raise ValueError("verification unavailable")
        monkeypatch.setattr(mech, "build_verification_result_bridge", fail_verification)
    else:
        original = cli.write_json
        failed_path = tmp_path / "action.json" if failure_phase == "action_write" else pre
        def fail_write(path, value):
            if path == failed_path:
                raise OSError("output became unavailable after execution")
            original(path, value)
        monkeypatch.setattr(cli, "write_json", fail_write)
    monkeypatch.setattr(sys, "argv", ["glass-clerk", *args, "--output-pre-action-json", str(pre)])
    assert cli.main() == cli.CLI_EXIT_INTERNAL_ERROR
    error = json.loads(capsys.readouterr().out)
    assert error["reason_code"] == "ACTION_REPORTING_FAILED"
    assert error["execution_started"] is True
    assert error["action_outcome"] == "succeeded"
    assert error["action_wrapper_result"]["details"]["exit_code"] == 0
    assert "Do not rerun" in error["recovery"]
    assert effect.read_text() == "effect\n"
    if failure_phase != "action_write":
        assert json.loads((tmp_path / "action.json").read_text()) == error["action_wrapper_result"]


def test_unknown_capture_outcome_is_not_reported_as_unstarted(monkeypatch, capsys):
    def fail_capture(**kwargs):
        raise mech.ActionReportingError(RuntimeError("capture failed"), phase="action_capture")
    monkeypatch.setattr(cli, "run_shadow_mech_flow", fail_capture)
    monkeypatch.setattr(sys, "argv", ["glass-clerk", "mech-shadow", "--envelope-json", "unused.json"])
    assert cli.main() == cli.CLI_EXIT_INTERNAL_ERROR
    error = json.loads(capsys.readouterr().out)
    assert error["execution_started"] is True
    assert error["action_outcome"] == "unknown"
    assert error["action_wrapper_result"] is None


def test_hardlinked_outputs_are_rejected_before_any_effect(command, tmp_path):
    args, effect = command
    action = tmp_path / "action.json"
    action.write_text("preserve existing output")
    alias = tmp_path / "pre.json"
    os.link(action, alias)
    for _ in range(2):
        code, result = _run([*args, "--output-pre-action-json", str(alias)])
        assert code == cli.CLI_EXIT_INVALID_INPUT
        assert "before execution" in result["error_message"]
        assert not effect.exists()
        assert action.read_text() == "preserve existing output"
        assert alias.read_text() == "preserve existing output"
