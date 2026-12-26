from copy import deepcopy

import pytest

from glass_clerk.mech_gate import EXIT_FAIL_BINDING, evaluate_bound_bundle, validate_mech_gate_summary
from glass_clerk.mech_integration import build_decision_receipt_v2, build_verification_result_bridge
from glass_clerk.strict_json import load_object, sha256_hex, write
from test_bound_action_states import _flow, ROOT


def _rebind(bundle):
    """Recompute dependent evidence; structural validation must still reject bad execution claims."""
    envelope = bundle['envelope']['payload']
    pre = bundle['pre_action']['payload']
    wrapper = bundle['action_wrapper']['payload']
    details = wrapper['details']
    command = details['command']
    receipt = build_decision_receipt_v2(policy_id=pre['pack_id'], policy_version=pre['policy_pack_version'],
        policy_artifact_hash=pre['policy_artifact_hash'], policy_validation_hash=pre['policy_validation_hash'],
        brief_id=envelope.get('brief_id') or envelope['task_id'], brief_payload=envelope,
        decision=pre['decision'], reasons=pre['reason_codes'],
        tool_call_hashes=[sha256_hex(command)] if command else [], output_payload=wrapper)
    bundle['receipt']['payload'] = receipt
    bundle['verification']['payload'] = build_verification_result_bridge(task_envelope=envelope,
        pre_action_result=pre, action_wrapper_result=wrapper, decision_receipt=receipt,
        control_proof_report=bundle['control_proof']['payload'],
        control_cases_payload=bundle['control_proof']['cases_payload'], execution_id=envelope.get('execution_id'))
    execution = bundle['execution']
    for field in ['exit_code', 'resolved_executable_path', 'stderr_bytes', 'stderr_sha256', 'stdout_bytes', 'stdout_sha256', 'cwd']:
        execution[field] = details[field]
    execution.update(status=wrapper['status'], action_requested=bool(command), command_argv=command,
                     requested_command_argv=command, executed_command_argv=details['executed_command'],
                     command_policy=wrapper['command_policy'])
    for section in ['action_wrapper', 'receipt', 'verification', 'control_proof']:
        bundle[section]['sha256'] = sha256_hex(bundle[section]['payload'])
    bundle.pop('bundle_sha256', None)
    bundle['bundle_sha256'] = sha256_hex(bundle)


@pytest.fixture(scope='module')
def successful_evidence(tmp_path_factory):
    path = tmp_path_factory.mktemp('successful-evidence')
    out, _, trust = _flow(path, 'succeeded')
    return out['bound_bundle'], trust


@pytest.mark.parametrize('patch', [
    {'stdout': None}, {'stderr': 4}, {'timeout_s': 0}, {'timeout_s': -1}, {'timeout_s': 1.5},
    {'stdout_bytes': -1}, {'stderr_bytes': -1}, {'stdout_bytes': 1.5}, {'stderr_bytes': False},
    {'executed': False}, {'succeeded': False}, {'timed_out': True}, {'executed': 1}, {'succeeded': 1},
    {'cwd': 'relative'}, {'resolved_executable_path': 'relative'},
    {'executed_command': ['/different/executable']}, {'executed_command': []},
    {'stdout_sha256': 'X' * 64}, {'stderr_sha256': 'X' * 64},
    {'stdout': 'x' * 65537}, {'stderr': 'x' * 65537},
])
def test_gate_rejects_malformed_execution_even_with_matching_owner_copy_and_rebound_hashes(
    tmp_path, successful_evidence, patch,
):
    original, trust = successful_evidence
    bundle = deepcopy(original)
    bundle['action_wrapper']['payload']['details'].update(patch)
    _rebind(bundle)
    path, owner_path = tmp_path / 'bundle.json', tmp_path / 'owner-wrapper.json'
    write(path, bundle)
    write(owner_path, bundle['action_wrapper']['payload'])
    code, summary = evaluate_bound_bundle(path, **(trust | {'trusted_action_result_path': owner_path}))
    assert code == EXIT_FAIL_BINDING
    assert summary['artifact_verified'] is False
    assert summary['authorization_decision'] == 'allow'
    assert summary['observed_false_allow'] == 0
    assert summary['observed_control_status'] == 'PASS'
    assert summary['observed_pack_id'] == 'vendor_onboarding_b_global_v1'
    assert summary['observed_bundle_sha256'] == bundle['bundle_sha256']
    assert summary['side_effect_authorized'] is False
    assert validate_mech_gate_summary(summary) == summary


@pytest.mark.parametrize('patch', [{'cwd': '/unexpected'}, {'resolved_executable_path': '/unexpected'},
                                  {'executed_command': ['/unexpected']}])
def test_unrequested_execution_cannot_claim_process_identity(tmp_path, patch):
    bundle = load_object(ROOT / 'artifacts/mech_bound_bundle.json')
    bundle['action_wrapper']['payload']['details'].update(patch)
    _rebind(bundle)
    path = tmp_path / 'bundle.json'
    write(path, bundle)
    code, summary = evaluate_bound_bundle(path)
    assert code == EXIT_FAIL_BINDING
    assert summary['side_effect_authorized'] is False


@pytest.mark.parametrize('patch', [{'mech_spec': 'wrong'}, {'gate_scope': 'wrong'},
                                  {'gate_decision': 'wrong'}, {'reason_code': 'wrong'},
                                  {'observed_bundle_sha256': 'X' * 64}])
def test_summary_identity_and_reason_are_individually_validated(patch):
    summary = load_object(ROOT / 'artifacts/mech_gate_summary.json')
    with pytest.raises(ValueError):
        validate_mech_gate_summary(summary | patch)


def test_failed_gate_summary_cannot_authorize_execution():
    summary = load_object(ROOT / 'artifacts/mech_gate_summary.json')
    summary.update(gate_decision='FAIL', reason_code='FAIL_EXECUTION', side_effect_authorized=True)
    with pytest.raises(ValueError):
        validate_mech_gate_summary(summary)
