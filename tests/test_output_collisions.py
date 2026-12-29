"""Exercise the CLI against disposable evidence, including installed resource stand-ins."""
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

import pytest

from glass_clerk.control_proof import run_control_proof
from glass_clerk.output_paths import validate_output_paths


ROOT = Path(__file__).resolve().parents[1]
PACK = "vendor_onboarding_b_global_v1"
OUTPUTS = ["action-wrapper", "pre-action", "verification", "bound-bundle"]


def run_cli(directory, *args):
    proc = subprocess.run(
        [sys.executable, ROOT / "bin/glass-clerk", *args], cwd=directory,
        env=dict(os.environ, PYTHONPATH=str(directory / "src")), capture_output=True, text=True, timeout=20,
    )
    return proc.returncode, json.loads(proc.stdout)


@pytest.fixture
def evidence(tmp_path):
    # A regression must never be able to overwrite the checkout's packaged pins.
    package = tmp_path / "src/glass_clerk"
    shutil.copytree(ROOT / "src/glass_clerk", package, ignore=shutil.ignore_patterns("__pycache__"))
    resources = package / "resources"
    (tmp_path / "packs").mkdir()
    paths = {
        "envelope": tmp_path / "envelope.json",
        "report": tmp_path / "proof.json",
        "cases": tmp_path / "cases.json",
        "policy": tmp_path / "packs/renamed.json",
        "pinned_policy": resources / f"policy_packs/{PACK}.json",
        "pinned_cases": resources / f"control_cases/control_cases_{PACK}.json",
        "executable": tmp_path / "action",
    }
    shutil.copyfile(ROOT / f"demo/mech_task_envelope_{PACK}.json", paths["envelope"])
    shutil.copyfile(ROOT / f"demo/control_cases_{PACK}.json", paths["cases"])
    shutil.copyfile(paths["pinned_policy"], paths["policy"])
    run_control_proof(cases_file=paths["cases"], output_json=paths["report"])
    paths["executable"].write_text("#!/bin/sh\necho started >> effect.txt\n")
    paths["executable"].chmod(0o700)
    return paths


def shadow_args(paths):
    command = shlex.quote(str(paths["executable"]))
    return ["mech-shadow", "--envelope-json", paths["envelope"], "--control-proof-report-json", paths["report"],
            "--packs-dir", paths["policy"].parent, "--control-cases-file", paths["cases"],
            "--action-cmd", command, "--allowed-command", command, "--enforce-blocking"]


def rejected(directory, args, sources):
    before = {path: path.read_bytes() for path in sources}
    code, error = run_cli(directory, *args)
    assert (code, error.get("reason_code")) == (2, "INVALID_INPUT"), error
    assert "before execution" in error["error_message"]
    assert not (directory / "effect.txt").exists()
    assert {path: path.read_bytes() for path in before} == before


@pytest.mark.parametrize("source", ["envelope", "pinned_cases"])
def test_no_command_cannot_replace_envelope_or_inferred_cases(tmp_path, evidence, source):
    rejected(tmp_path, ["mech-shadow", "--envelope-json", evidence["envelope"],
                        "--control-proof-report-json", evidence["report"],
                        "--output-action-wrapper-json", evidence[source]], evidence.values())


@pytest.mark.parametrize("output,source,alias", [
    ("action-wrapper", "envelope", "direct"),
    ("pre-action", "report", "hardlink"),
    ("verification", "cases", "symlink"),
    ("bound-bundle", "policy", "relative"),
    ("bound-bundle", "pinned_cases", "hardlink"),
    ("verification", "pinned_policy", "symlink"),
    ("pre-action", "executable", "direct"),
])
def test_shadow_rejects_before_action_or_any_output(tmp_path, evidence, output, source, alias):
    target = evidence[source]
    link = tmp_path / "alias"
    if alias == "hardlink":
        link.hardlink_to(target)
    elif alias == "symlink":
        link.symlink_to(target)
    elif alias == "relative":
        link = Path("packs/..") / target.relative_to(tmp_path)
    else:
        link = target
    args = shadow_args(evidence)
    for name in OUTPUTS:
        args += [f"--output-{name}-json", link if name == output else tmp_path / "out" / name]
    rejected(tmp_path, args, evidence.values())
    assert not (tmp_path / "out").exists()


def test_existing_output_is_allowed_unless_it_aliases_an_input(tmp_path):
    source = tmp_path / "input.json"
    output = tmp_path / "output.json"
    source.write_text("original")
    output.write_text("previous result")

    validate_output_paths([output], inputs=[source])
    assert output.read_text() == "previous result"
    with pytest.raises(ValueError, match="output must be distinct"):
        validate_output_paths([source], inputs=[source])


def test_distinct_outputs_execute_once_and_adapter_preserves_replayed_bundle(tmp_path, evidence):
    args = shadow_args(evidence)
    for name in OUTPUTS:
        args += [f"--output-{name}-json", name]
    before = {path: path.read_bytes() for path in evidence.values()}
    code, summary = run_cli(tmp_path, *args)
    assert code == 0 and summary["action_wrapper_status"] == "succeeded"
    assert (tmp_path / "effect.txt").read_text() == "started\n"
    assert {path: path.read_bytes() for path in before} == before
    trust = ["--trusted-envelope-json", evidence["envelope"], "--trusted-action-result-json", "action-wrapper",
             "--allowed-command", shlex.quote(str(evidence["executable"]))]
    code, gate = run_cli(tmp_path, "mech-gate", "--bundle-json", "bound-bundle", *trust)
    assert code == 0 and gate["side_effect_authorized"] is True
    assert json.loads((tmp_path / "pre-action").read_text())["mech_decision"] == "allow"
    assert json.loads((tmp_path / "verification").read_text())["verified"] is True
    (tmp_path / "gate.json").write_text(json.dumps(gate))
    adapter = ["packet-gate-adapter", "--artifact-json", "gate.json", *trust, "--output-json"]
    bundle = tmp_path / "bound-bundle"
    original = bundle.read_bytes()
    code, error = run_cli(tmp_path, *adapter, bundle)
    assert code == 2 and error["reason_code"] == "INVALID_INPUT"
    assert bundle.read_bytes() == original
    assert run_cli(tmp_path, *adapter, "adapter.json")[1]["status"] == "pass"


@pytest.mark.parametrize("command", ["control-proof", "code-policy", "packet-gate-adapter", "worked-example"])
def test_related_commands_check_late_outputs_before_first_write(tmp_path, evidence, command):
    first = tmp_path / "first.json"
    if command == "control-proof":
        args = [command, "--cases-file", evidence["cases"], "--output-json", first, "--output-md", evidence["cases"]]
    elif command == "code-policy":
        args = [command, "--path", evidence["executable"], "--output-json", first,
                "--output-adapter-json", evidence["executable"]]
    elif command == "packet-gate-adapter":
        artifact = tmp_path / "pre.json"
        artifact.write_text('{"spec":"glass_clerk_mech_pre_action_result_v1","mech_decision":"allow"}')
        args = [command, "--artifact-json", artifact, "--output-json", first,
                "--receipt-json", evidence["report"], "--output-receipt-json", evidence["report"]]
    else:
        first = tmp_path / "input_envelope.json"
        (tmp_path / "worked_example_summary.md").symlink_to(evidence["envelope"])
        args = ["worked-example-global-vendor-onboarding", "--envelope-json", evidence["envelope"],
                "--output-dir", tmp_path]
    rejected(tmp_path, args, evidence.values())
    assert not first.exists()


def test_action_created_alias_is_a_reporting_failure_not_permission_to_retry(tmp_path, evidence):
    with evidence["executable"].open("a") as script:
        script.write("ln envelope.json result.json\n")
    original = evidence["envelope"].read_bytes()
    code, error = run_cli(tmp_path, *shadow_args(evidence), "--output-action-wrapper-json", "result.json")
    assert evidence["envelope"].read_bytes() == original
    assert code == 1 and error["reason_code"] == "ACTION_REPORTING_FAILED"
    assert error["execution_started"] is True and error["action_outcome"] == "succeeded"
    assert "Do not rerun" in error["recovery"]
    assert (tmp_path / "effect.txt").read_text() == "started\n"
