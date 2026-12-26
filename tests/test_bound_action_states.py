from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import shlex
import sys

import pytest

from glass_clerk.control_proof import run_control_proof
from glass_clerk.mech_integration import run_shadow_mech_flow
from glass_clerk.mech_gate import EXIT_FAIL_BINDING, EXIT_FAIL_EXECUTION, evaluate_bound_bundle, validate_mech_gate_summary
from glass_clerk.strict_json import load_object, sha256_hex, write

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / 'demo/control_cases_vendor_onboarding_b_global_v1.json'


def _flow(tmp_path, state):
    envelope = load_object(ROOT / 'demo/mech_task_envelope_vendor_onboarding_b_global_v1.json')
    envelope['brief_id'] = 'specific-brief'
    envelope['execution_id'] = 'specific-execution'
    script = "import sys; sys.stdout.write('x' * 65536); sys.stderr.write('warning')"
    if state == 'blocked':
        envelope['action']['requires_approval'] = True
    elif state == 'timed_out':
        script = 'import time; time.sleep(3)'
    elif state == 'failed':
        script = 'raise SystemExit(7)'
    argv = [sys.executable, '-c', script]
    if state == 'invoke_error':
        argv = [str(tmp_path / 'missing-executable')]
    envelope_path = tmp_path / 'envelope.json'
    write(envelope_path, envelope)
    report = tmp_path / 'control.json'
    run_control_proof(cases_file=CASES, output_json=report, output_md=None, output_kpi_json=None)
    out = run_shadow_mech_flow(envelope_path=envelope_path, action_command=shlex.join(argv),
        action_timeout_s=1, enforce_blocking=True, allowed_command_prefixes=[argv],
        control_proof_report_path=report, control_cases_path=CASES, unsafe_capture_output_text=True,
        execution_cwd=tmp_path)
    bundle_path = tmp_path / 'bundle.json'
    wrapper_path = tmp_path / 'wrapper.json'
    write(bundle_path, out['bound_bundle'])
    write(wrapper_path, out['action_wrapper_result'])
    trust = dict(trusted_allowed_commands=[argv], trusted_envelope_path=envelope_path,
                 trusted_action_result_path=wrapper_path)
    return out, bundle_path, trust


@pytest.mark.parametrize('state', ['blocked', 'succeeded', 'failed', 'invoke_error', 'timed_out'])
def test_complete_action_states_round_trip_through_gate(tmp_path, state):
    out, path, trust = _flow(tmp_path, state)
    assert out['action_wrapper_result']['status'] == state
    code, summary = evaluate_bound_bundle(path, **trust)
    assert code == (0 if state == 'succeeded' else EXIT_FAIL_EXECUTION)
    assert summary['artifact_verified'] is True
    assert summary['authorization_decision'] == ('escalate' if state == 'blocked' else 'allow')
    assert summary['observed_verified'] is (state == 'succeeded')
    assert summary['side_effect_authorized'] is (state == 'succeeded')
    assert summary['observed_pack_id'] == 'vendor_onboarding_b_global_v1'
    assert summary['observed_false_allow'] == 0
    assert summary['observed_control_status'] == 'PASS'
    assert summary['observed_bundle_sha256'] == out['bound_bundle']['bundle_sha256']
    assert summary['bundle_path'] == str(path)
    assert validate_mech_gate_summary(summary) == summary
    assert out['verification_result']['execution_id'] == 'specific-execution'
    assert out['decision_receipt']['brief_id'] == 'specific-brief'


@pytest.mark.parametrize('name', ['', '../source.json', r'dir\source.json', None])
def test_bundle_source_names_cannot_claim_paths(tmp_path, name):
    bundle = load_object(ROOT / 'artifacts/mech_bound_bundle.json')
    bundle['envelope']['source_name'] = name
    bundle.pop('bundle_sha256')
    bundle['bundle_sha256'] = sha256_hex(bundle)
    path = tmp_path / 'bundle.json'
    write(path, bundle)
    code, summary = evaluate_bound_bundle(path)
    assert code == EXIT_FAIL_BINDING
    assert summary['side_effect_authorized'] is False


@pytest.mark.parametrize('contents', [None, '{}', 'not json'])
def test_unusable_bundle_failure_summary_keeps_path_and_null_observations(tmp_path, contents):
    path = tmp_path / 'bundle.json'
    if contents is not None:
        path.write_text(contents)
    code, summary = evaluate_bound_bundle(path)
    assert code != 0
    assert summary['bundle_path'] == str(path)
    assert summary['side_effect_authorized'] is False
    for field in ['authorization_decision', 'observed_bundle_sha256', 'observed_false_allow',
                  'observed_control_status', 'observed_pack_id', 'observed_verified']:
        assert summary[field] is None
    assert validate_mech_gate_summary(summary) == summary
