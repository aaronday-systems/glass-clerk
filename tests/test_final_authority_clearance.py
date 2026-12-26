from copy import deepcopy
from pathlib import Path
import subprocess

import pytest

from glass_clerk import mech_integration as mech
from glass_clerk import antigravity
from glass_clerk.mech_gate import evaluate_bound_bundle, validate_mech_gate_summary, EXIT_FAIL_BINDING, EXIT_FAIL_EXECUTION
from glass_clerk.strict_json import load_object, sha256_hex, write
from test_rebound_execution_evidence import _rebind
from test_bound_action_states import _flow, ROOT
from test_antigravity_policy import _control_plane_preflight


@pytest.fixture(scope='module')
def evidence_states(tmp_path_factory):
    return {state: _flow(tmp_path_factory.mktemp(state), state) for state in ['succeeded', 'blocked', 'failed']}


@pytest.mark.parametrize('state,patch', [
    ('blocked', {'cwd': 'relative'}), ('blocked', {'executed_command': ['/unexpected']}),
    ('blocked', {'command': ['']}), ('succeeded', {'resolved_executable_path': 'relative'}),
    ('succeeded', {'executed_command': ['/different', '-c', "import sys; sys.stdout.write('x' * 65536); sys.stderr.write('warning')"]}),
    ('failed', {'exit_code': None}), ('failed', {'exit_code': 0}), ('failed', {'error_code': 'timeout'}),
    ('succeeded', {'error_code': 'timeout'}),
])
def test_rebound_wrapper_must_obey_each_status_and_execution_identity_constraint(tmp_path, evidence_states, state, patch):
    out, _, trust = evidence_states[state]
    bundle = deepcopy(out['bound_bundle'])
    bundle['action_wrapper']['payload']['details'].update(patch)
    _rebind(bundle)
    path, owner = tmp_path / 'bundle.json', tmp_path / 'owner.json'
    write(path, bundle)
    write(owner, bundle['action_wrapper']['payload'])
    code, summary = evaluate_bound_bundle(path, **(trust | {'trusted_action_result_path': owner}))
    assert code == EXIT_FAIL_BINDING
    assert summary['artifact_verified'] is False
    assert summary['side_effect_authorized'] is False


def test_failed_exit_one_is_verified_failure_evidence(tmp_path, evidence_states):
    out, _, trust = evidence_states['failed']
    bundle = deepcopy(out['bound_bundle'])
    bundle['action_wrapper']['payload']['details']['exit_code'] = 1
    _rebind(bundle)
    path, owner = tmp_path / 'bundle.json', tmp_path / 'owner.json'
    write(path, bundle); write(owner, bundle['action_wrapper']['payload'])
    code, summary = evaluate_bound_bundle(path, **(trust | {'trusted_action_result_path': owner}))
    assert code == EXIT_FAIL_EXECUTION
    assert summary['artifact_verified'] is True
    assert summary['observed_verified'] is False
    bundle['metadata']['git_commit'] = 'X' * 40
    bundle.pop('bundle_sha256'); bundle['bundle_sha256'] = sha256_hex(bundle)
    write(path, bundle)
    code, summary = evaluate_bound_bundle(path, **(trust | {'trusted_action_result_path': owner}))
    assert code == EXIT_FAIL_BINDING
    assert summary['observed_verified'] is False


@pytest.mark.parametrize('missing', ['trusted_envelope_path', 'trusted_action_result_path'])
def test_each_gate_owned_execution_input_is_required_independently(evidence_states, missing):
    _, path, trust = evidence_states['succeeded']
    code, summary = evaluate_bound_bundle(path, **{k: v for k, v in trust.items() if k != missing})
    assert code == EXIT_FAIL_BINDING
    assert summary['side_effect_authorized'] is False


@pytest.mark.parametrize('patch', [{'gate_decision': 'FAIL', 'reason_code': 'unknown'}, {'observed_bundle_sha256': 1}])
def test_gate_summary_rejects_unknown_failure_reasons_and_nonstring_hashes(patch):
    summary = load_object(ROOT / 'artifacts/mech_gate_summary.json')
    with pytest.raises(ValueError):
        validate_mech_gate_summary(summary | patch)


def test_legacy_control_timestamp_is_excluded_from_binding(tmp_path):
    bundle = load_object(ROOT / 'artifacts/mech_bound_bundle.json')
    bundle['control_proof']['payload']['summary']['evaluated_at_utc'] = '2000-01-01T00:00:00Z'
    _rebind(bundle)
    write(tmp_path / 'bundle.json', bundle)
    code, summary = evaluate_bound_bundle(tmp_path / 'bundle.json')
    assert code == 0
    assert summary['artifact_verified'] is True


def test_equal_priority_allows_select_global_policy_before_later_named_layer():
    envelope = load_object(ROOT / 'demo/mech_task_envelope_vendor_onboarding_b_global_v1.json')
    envelope['policy_layers'] = [{'policy_id': 'zzzz', 'policy_version': 'v1', 'policy_hash': 'a' * 64,
                                  'priority': 1000, 'decision': 'allow'}]
    assert mech.evaluate_pre_action(task_envelope=envelope)['pack_id'] == 'vendor_onboarding_b_global_v1'


@pytest.mark.parametrize('patch', [{'action': {'requires_approval': 1}}, {'policy_layers': {}}])
def test_loader_itself_rejects_weakly_typed_authority_before_evaluation(tmp_path, patch):
    envelope = load_object(ROOT / 'demo/mech_task_envelope_vendor_onboarding_b_global_v1.json')
    write(tmp_path / 'envelope.json', envelope | patch)
    with pytest.raises(ValueError):
        mech.load_task_envelope(tmp_path / 'envelope.json')


def test_preflight_duplicate_flags_are_normalized_and_non_json_flags_rejected():
    source = _control_plane_preflight(scope_flags=['disposable_workspace', 'disposable_workspace'])
    assert antigravity.classification_metadata_from_control_plane_preflight(source)['source_scope_flags'] == ['disposable_workspace']
    source['scope'][0]['flags'] = ('disposable_workspace',)
    with pytest.raises(ValueError):
        antigravity.envelope_from_control_plane_preflight(source)
    source = _control_plane_preflight(); source['gate_id'] = None
    with pytest.raises(ValueError):
        antigravity.envelope_from_control_plane_preflight(source)


def test_preflight_runner_preserves_caller_resource_paths(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(antigravity, 'run_shadow_mech_flow', lambda **kw: calls.append(kw) or {})
    antigravity.run_control_plane_antigravity_preflight(preflight=_control_plane_preflight(),
        envelope_path=tmp_path / 'envelope.json', control_cases_path=tmp_path / 'cases.json', packs_dir=tmp_path / 'packs')
    assert calls == [dict(envelope_path=tmp_path / 'envelope.json', control_cases_path=tmp_path / 'cases.json',
                         packs_dir=tmp_path / 'packs', action_command='', action_timeout_s=5, enforce_blocking=False)]


def test_timeout_reaps_child_after_termination(monkeypatch, tmp_path):
    import io
    from types import SimpleNamespace
    waits, killed = [], []
    def wait(timeout=None):
        waits.append(timeout)
        if timeout is not None:
            raise subprocess.TimeoutExpired('fixture', timeout)
        return -9
    process = SimpleNamespace(stdout=io.BytesIO(), stderr=io.BytesIO(), pid=123, wait=wait)
    monkeypatch.setattr(mech.subprocess, 'Popen', lambda *a, **kw: process)
    monkeypatch.setattr(mech.os, 'killpg', lambda pid, sig: killed.append(pid))
    result = mech._run_command_with_timeout(command=['fixture'], timeout_s=1, resolved_executable_path='/fixture',
        unsafe_capture_output_text=False, execution_cwd=tmp_path)
    assert result['timed_out'] is True
    assert waits == [1, None]
    assert killed == [123]


def test_tool_provenance_uses_installed_distribution_and_explicit_unknown_fallback(monkeypatch):
    def version(name):
        if name.lower() != 'glass-clerk':
            raise mech.metadata.PackageNotFoundError(name)
        return '9.8.7'
    monkeypatch.setattr(mech.metadata, 'version', version)
    assert mech._tool_version() == '9.8.7'
    def absent(name):
        raise mech.metadata.PackageNotFoundError(name)
    monkeypatch.setattr(mech.metadata, 'version', absent)
    assert mech._tool_version() == '0+unknown'
