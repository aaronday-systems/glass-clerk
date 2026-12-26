from copy import deepcopy
import io
import json
import shlex
import shutil
import sys
from types import SimpleNamespace

import pytest

from glass_clerk import antigravity, cli, terminal, worked_example
from glass_clerk import mech_integration as mech
from glass_clerk.control_proof import load_control_cases, run_control_proof
from glass_clerk.mech_gate import evaluate_bound_bundle, EXIT_FAIL_BINDING
from glass_clerk.strict_json import load_object, write
from test_antigravity_policy import _control_plane_preflight
from test_bound_action_states import _flow, ROOT, CASES
from test_cli_dispatch_clearance import _invoke
from test_rebound_execution_evidence import _rebind


@pytest.mark.parametrize('flags', [('disposable_workspace',), [1], [True]])
def test_preflight_field_mapper_rejects_non_json_or_nonstring_flags(flags):
    source = _control_plane_preflight()
    source['scope'][0]['flags'] = flags
    with pytest.raises(ValueError):
        antigravity.fields_from_control_plane_preflight(source)


def test_preflight_envelope_has_canonical_risk_identity():
    assert antigravity.envelope_from_control_plane_preflight(_control_plane_preflight())['action']['risk_level'] == 'medium'


@pytest.mark.parametrize('field', ['pack_id', 'form_id'])
def test_control_case_identity_type_errors_are_validation_errors(tmp_path, field):
    cases = load_object(CASES)
    cases[field] = 1
    write(tmp_path / 'cases.json', cases)
    with pytest.raises(ValueError):
        load_control_cases(tmp_path / 'cases.json')


@pytest.mark.parametrize('values', ['', {'a' * 64}])
def test_receipt_hashes_require_a_sequence_of_hashes(values):
    with pytest.raises(ValueError):
        mech.build_decision_receipt_v2(decision='allow', policy_id='p', policy_version='v1',
            policy_artifact_hash='a' * 64, policy_validation_hash='b' * 64, brief_id='brief',
            brief_payload={}, output_payload={}, reasons=[], tool_call_hashes=values)


def test_git_lookup_uses_portable_lowercase_executable_name(monkeypatch):
    calls = []
    def which(name, *, path):
        return '/usr/bin/git' if name == 'git' else None
    monkeypatch.setattr(mech.shutil, 'which', which)
    monkeypatch.setattr(mech.subprocess, 'run', lambda *a, **kw: calls.append(a) or SimpleNamespace(returncode=0, stdout='abc\n'))
    assert mech._git_commit() is None  # invalid object ID never becomes provenance
    assert calls  # metadata lookup must still run on a case-sensitive executable search


def test_nonexistent_absolute_executable_is_unresolved(tmp_path):
    assert mech._resolve_executable([str(tmp_path / 'absent')], execution_cwd=tmp_path) is None


@pytest.mark.parametrize('policy', ['explicit', 'deny_all'])
def test_shadow_honors_capture_and_policy_without_inventing_execution_id(tmp_path, policy):
    envelope = load_object(ROOT / 'demo/mech_task_envelope_vendor_onboarding_b_global_v1.json')
    envelope.pop('execution_id', None)
    write(tmp_path / 'envelope.json', envelope)
    argv = [sys.executable, '-c', "print('captured')"]
    run_control_proof(cases_file=CASES, output_json=tmp_path / 'control.json', output_md=None, output_kpi_json=None)
    out = mech.run_shadow_mech_flow(envelope_path=tmp_path / 'envelope.json', control_cases_path=CASES,
        control_proof_report_path=tmp_path / 'control.json',
        action_command=shlex.join(argv), allowed_command_prefixes=[argv], command_policy_id=policy,
        enforce_blocking=True, unsafe_capture_output_text=True, execution_cwd=tmp_path)
    assert out['verification_result']['execution_id'] is None
    wrapper = out['action_wrapper_result']
    assert wrapper['status'] == ('succeeded' if policy == 'explicit' else 'blocked')
    if policy == 'explicit':
        assert wrapper['details']['stdout'] == 'captured\n'
    else:
        assert 'stdout' not in wrapper['details']


@pytest.mark.parametrize('state', ['blocked', 'succeeded'])
def test_gate_rejects_rebound_wrong_status_or_relative_execution_identity(tmp_path, state):
    out, path, trust = _flow(tmp_path, state)
    bundle = deepcopy(out['bound_bundle'])
    wrapper = bundle['action_wrapper']['payload']
    if state == 'blocked':
        wrapper['status'] = 'invoke_error'
        wrapper['details']['error_code'] = 'invoke_error'
    else:
        wrapper['details']['resolved_executable_path'] = 'relative'
        wrapper['details']['executed_command'][0] = 'relative'
    _rebind(bundle)
    write(path, bundle)
    write(trust['trusted_action_result_path'], wrapper)
    code, summary = evaluate_bound_bundle(path, **trust)
    assert code == EXIT_FAIL_BINDING
    assert summary['artifact_verified'] is False
    assert summary['side_effect_authorized'] is False


def test_cli_failed_verification_is_nonzero_even_without_requested_action(monkeypatch, capsys):
    monkeypatch.setattr(cli, 'run_shadow_mech_flow', lambda **kw: {
        'action_wrapper_result': {'status': 'not_requested', 'details': {'requested': False, 'exit_code': None, 'error_code': 'no_command'}},
        'verification_result': {'verified': False, 'gate': 'deny'},
        'pre_action_result': {'mech_decision': 'allow', 'task_id': 'task'},
        'decision_receipt': {'decision': 'allow', 'spec': 'DecisionReceipt_v2'}})
    assert _invoke(monkeypatch, capsys, ['mech-shadow', '--envelope-json', 'envelope'])[0] == 2


@pytest.mark.parametrize('argv', [
    ['list-packs'],
    ['validate-pack', '--pack', 'vendor_onboarding_b_global_v1', '--form-id', 'vendor-onboarding-v1', '--fields', '{}'],
    ['control-proof'],
])
def test_cli_default_pack_directory_is_usable(monkeypatch, capsys, tmp_path, argv):
    monkeypatch.chdir(tmp_path)
    code, output = _invoke(monkeypatch, capsys, argv)
    assert code == 0
    assert json.loads(output)
    assert not list(tmp_path.iterdir())


def test_cli_scan_defaults_render_relative_paths_without_writing_outputs(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    source = tmp_path / 'source.js'; source.write_text('eval(input)')
    code, output = _invoke(monkeypatch, capsys, ['code-policy', '--path', str(source)])
    assert code == 2
    assert json.loads(output)['files_scanned'] == ['source.js']
    assert list(tmp_path.iterdir()) == [source]


def test_cli_receipt_attachment_requires_explicit_destination(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    artifact, receipt = tmp_path / 'report.json', tmp_path / 'receipt.json'
    write(artifact, {'spec': 'glass_clerk_code_policy_report_v1', 'decision': 'deny'})
    write(receipt, {})
    code, _ = _invoke(monkeypatch, capsys, ['packet-gate-adapter', '--artifact-json', str(artifact), '--receipt-json', str(receipt)])
    assert code == 2
    assert set(tmp_path.iterdir()) == {artifact, receipt}
    assert load_object(receipt) == {}


def test_terminal_does_not_repair_invalid_json_by_trimming_nonwhitespace():
    app = terminal.GlassClerkTerminal(fields={'original': 1}, stdin=io.StringIO('{"new":2}X\n.\n'), stdout=io.StringIO())
    app.onecmd('edit-fields')
    assert app.fields == {'original': 1}
    assert 'error:' in app.stdout.getvalue()


def test_worked_example_uses_custom_policy_directory_at_both_evaluation_boundaries(monkeypatch, tmp_path):
    custom = tmp_path / 'packs'
    shutil.copytree(ROOT / 'src/glass_clerk/resources/policy_packs', custom)
    real_control, real_shadow = worked_example.run_control_proof, worked_example.run_shadow_mech_flow
    def control(**kwargs):
        assert kwargs.get('packs_dir') == custom
        return real_control(**kwargs)
    def shadow(**kwargs):
        assert kwargs.get('packs_dir') == custom
        return real_shadow(**kwargs)
    monkeypatch.setattr(worked_example, 'run_control_proof', control)
    monkeypatch.setattr(worked_example, 'run_shadow_mech_flow', shadow)
    assert worked_example.run_worked_example_global_vendor_onboarding(output_dir=tmp_path / 'out', packs_dir=custom)


def test_cli_empty_optional_example_paths_select_packaged_defaults(monkeypatch, capsys, tmp_path):
    code, output = _invoke(monkeypatch, capsys, ['worked-example-global-vendor-onboarding',
        '--output-dir', str(tmp_path / 'out'), '--envelope-json', '', '--cases-file', ''])
    assert code == 0
    assert json.loads(output)
    assert (tmp_path / 'out/mech_bound_bundle.json').is_file()
