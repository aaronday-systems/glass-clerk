from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import shlex
import sys

import pytest

from glass_clerk.mech_integration import evaluate_pre_action, run_action_wrapper, run_shadow_mech_flow
from glass_clerk.mech_gate import evaluate_bound_bundle, validate_mech_gate_summary
from glass_clerk.strict_json import load_object, write

ROOT = Path(__file__).resolve().parents[1]
ENVELOPE = ROOT / 'demo/mech_task_envelope_vendor_onboarding_b_global_v1.json'
CASES = ROOT / 'demo/control_cases_vendor_onboarding_b_global_v1.json'


def _envelope() -> dict:
    return load_object(ENVELOPE)


def _layer(decision: str) -> dict:
    return dict(policy_id='review_policy', policy_version='v1', policy_hash='b' * 64,
                decision=decision, reasons=['review:' + decision], priority=10)


@pytest.mark.parametrize('layers', [False, True])
@pytest.mark.parametrize(('action', 'reasons'), [
    ({'requires_approval': True}, ['require_approval:explicit']),
    ({'risk_level': ' HIGH '}, ['require_approval:risk_level:high']),
    ({'risk_level': 'critical'}, ['require_approval:risk_level:critical']),
    ({'requires_approval': True, 'risk_level': 'critical'},
     ['require_approval:explicit', 'require_approval:risk_level:critical']),
])
def test_approval_requirement_survives_policy_allow_and_never_executes(tmp_path: Path, layers: bool,
                                                                     action: dict, reasons: list[str]) -> None:
    envelope = _envelope()
    envelope['action'] = action
    if layers:
        envelope['policy_layers'] = [_layer('allow')]
    decision = evaluate_pre_action(task_envelope=envelope)
    assert decision['decision'] == 'escalate'
    assert decision['mech_decision'] == 'require_approval'
    assert decision['reason_codes'] == reasons
    marker = tmp_path / 'invoked'
    argv = [sys.executable, '-c', f'from pathlib import Path; Path({str(marker)!r}).touch()']
    result = run_action_wrapper(pre_action_result=decision, action_command=shlex.join(argv), timeout_s=2,
                               enforce_blocking=True, allowed_command_prefixes=[argv])
    assert result['status'] == 'blocked'
    assert result['details']['error_code'] == 'blocked_by_mech'
    assert result['details']['executed'] is False
    assert not marker.exists()


@pytest.mark.parametrize('decision', ['allow', 'deny', 'escalate', 'rewrite'])
@pytest.mark.parametrize('approval', [False, True])
def test_layer_decision_and_approval_precedence(decision: str, approval: bool) -> None:
    envelope = _envelope()
    envelope['policy_layers'] = [_layer(decision)]
    envelope['action'] = {'requires_approval': approval}
    result = evaluate_pre_action(task_envelope=envelope)
    expected = 'deny' if decision == 'deny' else 'escalate' if approval else decision
    assert result['decision'] == expected
    assert result['mech_decision'] == (expected if expected in {'allow', 'deny'} else 'require_approval')
    assert result['reason_codes'] == (['require_approval:explicit'] if approval and decision != 'deny'
                                      else ['review:' + decision])
    assert result['pack_id'] == 'review_policy'
    assert result['policy_artifact_hash'] == result['policy_validation_hash'] == 'b' * 64


@pytest.mark.parametrize('patch', [
    {'task_id': ''}, {'form_id': ''}, {'pack_id': ''}, {'fields': []},
    {'action': []}, {'action': {'intent': ''}}, {'action': {'intent': 1}},
    {'action': {'requires_approval': 'false'}}, {'action': {'risk_level': 'unknown'}},
    {'execution_id': ''}, {'execution_id': False}, {'brief_id': ''}, {'brief_id': 1},
    {'prompt': ''}, {'prompt': False}, {'adapter_metadata': []}, {'policy_layers': {}},
])
def test_envelope_optional_fields_cannot_weaken_the_typed_boundary(patch: dict) -> None:
    with pytest.raises(ValueError):
        evaluate_pre_action(task_envelope=_envelope() | patch)


@pytest.mark.parametrize('timeout', [0, -1, 1.5])
def test_execution_rejects_nonpositive_and_noninteger_timeouts(timeout: object) -> None:
    with pytest.raises(ValueError):
        run_action_wrapper(pre_action_result={'mech_decision': 'allow'}, action_command='',
                           timeout_s=timeout, enforce_blocking=True)


@pytest.mark.parametrize('decision', ['deny', 'escalate', 'rewrite'])
def test_bound_policy_decisions_round_trip_without_granting_action_authority(tmp_path: Path, decision: str) -> None:
    envelope = _envelope()
    envelope['policy_layers'] = [_layer(decision)]
    path = tmp_path / 'envelope.json'
    write(path, envelope)
    out = run_shadow_mech_flow(envelope_path=path, control_cases_path=CASES)
    bundle = tmp_path / 'bundle.json'
    write(bundle, out['bound_bundle'])
    code, summary = evaluate_bound_bundle(bundle)
    assert code == 0
    assert summary['authorization_decision'] == decision
    assert summary['artifact_verified'] is True
    assert summary['side_effect_authorized'] is False
    assert validate_mech_gate_summary(summary) == summary
