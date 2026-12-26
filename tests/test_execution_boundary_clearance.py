from copy import deepcopy
import hashlib
from pathlib import Path
import shlex
import sys

import pytest

from glass_clerk.antigravity import classification_metadata_from_control_plane_preflight, envelope_from_control_plane_preflight
from glass_clerk.mech_integration import (build_decision_receipt_v2, build_command_policy,
    build_verification_result_bridge, evaluate_policy_precedence, load_task_envelope,
    normalize_command_allowlist, run_action_wrapper)
from glass_clerk.strict_json import load_object, sha256_hex, write
from test_antigravity_policy import _control_plane_preflight
from test_bound_action_states import ROOT


@pytest.mark.parametrize('mode,error', [('missing', 'allowlist_required'), ('different', 'disallowed_command'),
                                      ('deny_all', 'blocked_by_policy'), ('no_decision', 'blocked_by_mech')])
def test_wrapper_blocks_every_missing_authority_boundary_and_preserves_attempt_context(tmp_path, mode, error):
    marker = tmp_path / 'must-not-exist'
    argv = [sys.executable, '-c', f'from pathlib import Path; Path({str(marker)!r}).touch()']
    allowed = [] if mode == 'missing' else [[sys.executable, '-c', 'pass']] if mode == 'different' else [argv]
    result = run_action_wrapper(pre_action_result={} if mode == 'no_decision' else {'mech_decision': 'allow'},
        action_command=shlex.join(argv), timeout_s=3, enforce_blocking=True,
        command_policy_id='deny_all' if mode == 'deny_all' else 'explicit',
        allowed_command_prefixes=allowed, execution_cwd=tmp_path)
    assert result['status'] == 'blocked'
    assert result['mech_decision_at_execution'] == ('deny' if mode == 'no_decision' else 'allow')
    details = result['details']
    assert details['error_code'] == error
    assert details['command'] == argv
    assert details['timeout_s'] == 3
    assert details['cwd'] == str(tmp_path)
    assert details['resolved_executable_path'] == str(Path(sys.executable).resolve())
    assert details['executed'] is False
    assert not marker.exists()


def test_allowlist_keeps_rules_after_empty_entries_and_normalizes_quoted_strings():
    rules = normalize_command_allowlist(allowed_commands=['python "two words"', [], ['z'], ['a'], ['z']])
    assert rules == [['a'], ['python', 'two words'], ['z']]
    policy = build_command_policy(command_policy_id='deny_all', allowed_commands=rules)
    assert policy['policy_id'] == 'deny_all'
    assert policy['rules'] == []
    with pytest.raises(ValueError):
        normalize_command_allowlist(allowed_commands=[[1]])


def test_binary_process_output_has_byte_hashes_and_replacement_text(tmp_path):
    argv = [sys.executable, '-c', "import os; os.write(1,b'\\xffout'); os.write(2,b'\\xferr')"]
    result = run_action_wrapper(pre_action_result={'mech_decision': 'allow'}, action_command=shlex.join(argv),
        timeout_s=3, enforce_blocking=True, allowed_command_prefixes=[argv],
        unsafe_capture_output_text=True, execution_cwd=tmp_path)
    assert result['status'] == 'succeeded'
    for stream, raw in [('stdout', b'\xffout'), ('stderr', b'\xferr')]:
        assert result['details'][stream] == raw.decode('utf-8', errors='replace')
        assert result['details'][stream + '_bytes'] == len(raw)
        assert result['details'][stream + '_sha256'] == hashlib.sha256(raw).hexdigest()


def test_existing_nonexecutable_file_returns_bound_invoke_error(tmp_path):
    executable = tmp_path / 'not-executable'
    executable.write_text('not executable')
    result = run_action_wrapper(pre_action_result={'mech_decision': 'allow'}, action_command=str(executable),
        timeout_s=3, enforce_blocking=True, allowed_command_prefixes=[[str(executable)]],
        unsafe_capture_output_text=True, execution_cwd=tmp_path)
    assert result['status'] == 'invoke_error'
    details = result['details']
    assert details['stdout'] == ''
    assert str(executable) in details['stderr']
    assert details['stderr_bytes'] == len(details['stderr'].encode('utf-8'))
    assert details['stderr_sha256'] == hashlib.sha256(details['stderr'].encode('utf-8')).hexdigest()


@pytest.mark.parametrize('hashes', ['a' * 64, ['a' * 63], ['X' * 64]])
def test_receipts_reject_malformed_tool_hash_arrays(hashes):
    with pytest.raises(ValueError):
        build_decision_receipt_v2(policy_id='policy', policy_version='v1', policy_artifact_hash='a' * 64,
            policy_validation_hash='b' * 64, brief_id='brief', brief_payload={}, decision='allow',
            reasons=[], tool_call_hashes=hashes, output_payload={})


def test_receipt_deduplicates_and_removes_empty_reasons():
    receipt = build_decision_receipt_v2(policy_id='policy', policy_version='v1', policy_artifact_hash='a' * 64,
        policy_validation_hash='b' * 64, brief_id='brief', brief_payload={}, decision='allow',
        reasons=[' ', ' approved ', 'approved'], tool_call_hashes=[], output_payload={})
    assert receipt['reasons'] == ['approved']


@pytest.mark.parametrize('terms', [{'required_terms': [' ', 'approved']}, {'banned_terms': [' ', 'secret']}])
def test_single_sided_term_policy_is_evaluated_and_retains_layer_provenance(terms):
    layer = {'policy_id': 'terms', 'policy_version': 'v1', 'policy_hash': 'a' * 64, 'priority': 4, **terms}
    result = evaluate_policy_precedence(policy_layers=[layer], prompt='approved')
    assert result['decision'] == 'allow'
    evaluated = result['layer_results'][0]
    for field in ['policy_id', 'policy_version', 'policy_hash', 'priority']:
        assert evaluated[field] == layer[field]
    assert evaluated['policy_artifact_hash'] == 'a' * 64
    assert evaluated['decision'] == 'allow'
    assert evaluated['reasons'] == []
    rejected = evaluate_policy_precedence(policy_layers=[layer], prompt='secret')
    assert rejected['decision'] == 'deny'


@pytest.mark.parametrize('patch', [{'extra': True}, {'form_id': ' '}, {'pack_id': ' '},
                                  {'action': {'extra': True}}])
def test_envelope_loader_rejects_unknown_fields_and_blank_identity(tmp_path, patch):
    envelope = load_object(ROOT / 'demo/mech_task_envelope_vendor_onboarding_b_global_v1.json')
    write(tmp_path / 'envelope.json', envelope | patch)
    with pytest.raises(ValueError):
        load_task_envelope(tmp_path / 'envelope.json')


def test_envelope_loader_normalizes_absent_action(tmp_path):
    envelope = load_object(ROOT / 'demo/mech_task_envelope_vendor_onboarding_b_global_v1.json')
    envelope.pop('action')
    write(tmp_path / 'envelope.json', envelope)
    assert load_task_envelope(tmp_path / 'envelope.json')['action'] == {}


@pytest.mark.parametrize('status', ['allowed', 'blocked', 'denied'])
def test_preflight_mapping_preserves_source_classification_and_task_identity(status):
    source = _control_plane_preflight(status=status, allowed=status == 'allowed')
    metadata = classification_metadata_from_control_plane_preflight(source)
    assert metadata['derived_fields'] == {'data_class': 'telemetry_metadata', 'requested_capability': 'connect_workspace',
                                          'scope_kind': 'disposable_workspace', 'workspace_class': 'sanitized_fixture_workspace'}
    assert metadata['mapping_id'] == 'control_plane_preflight_to_antigravity_fields_v1'
    assert metadata['source_receipt_sha256'] == sha256_hex(source)
    assert metadata['source_scope_flags'] == ['disposable_workspace']
    envelope = envelope_from_control_plane_preflight(source)
    assert envelope['task_id'] == 'ANTIGRAVITY-external-service-test'
    assert envelope['action']['intent'] == 'antigravity_external_service_preflight'


@pytest.mark.parametrize('where', ['root', 'scope', 'snapshot'])
def test_preflight_rejects_unknown_fields_at_every_authority_boundary(where):
    source = _control_plane_preflight()
    target = source if where == 'root' else source['scope'][0] if where == 'scope' else source['source_snapshot']
    target['invented_permission'] = True
    with pytest.raises(ValueError):
        envelope_from_control_plane_preflight(source)


@pytest.mark.parametrize('field,code,path', [
    ('policy_id', 'receipt_policy_mismatch', '/decision_receipt'),
    ('policy_artifact_hash', 'receipt_policy_mismatch', '/decision_receipt'),
    ('policy_validation_hash', 'receipt_policy_mismatch', '/decision_receipt'),
    ('decision', 'receipt_decision_mismatch', '/decision_receipt/decision'),
])
def test_verification_bridge_checks_each_receipt_binding_independently(field, code, path):
    bundle = load_object(ROOT / 'artifacts/mech_bound_bundle.json')
    receipt = bundle['receipt']['payload'] | {field: 'different'}
    result = build_verification_result_bridge(task_envelope=bundle['envelope']['payload'],
        pre_action_result=bundle['pre_action']['payload'], action_wrapper_result=bundle['action_wrapper']['payload'],
        decision_receipt=receipt, control_proof_report=bundle['control_proof']['payload'],
        control_cases_payload=bundle['control_proof']['cases_payload'])
    assert result['verified'] is False
    assert [(error['code'], error['path']) for error in result['errors']] == [(code, path)]
