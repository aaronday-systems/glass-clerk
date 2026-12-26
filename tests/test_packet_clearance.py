from __future__ import annotations

from pathlib import Path

import pytest

from glass_clerk.code_policy import scan_no_new_injection_surface
from glass_clerk.packet_gate_adapter import build_packet_gate_adapter_result, attach_adapter_result_to_receipt
from glass_clerk.mech_gate import evaluate_bound_bundle
from glass_clerk.strict_json import load_object, write
from test_bound_action_states import _flow

ROOT = Path(__file__).resolve().parents[1]


def test_adapter_reproduces_relative_bundle_and_rejects_a_forged_summary(tmp_path):
    out, bundle, trust = _flow(tmp_path, 'succeeded')
    code, summary = evaluate_bound_bundle(bundle, **trust)
    assert code == 0
    summary['bundle_path'] = bundle.name
    artifact = tmp_path / 'gate.json'
    write(artifact, summary)
    result = build_packet_gate_adapter_result(artifact_path=artifact, **trust)
    assert result['status'] == 'pass'
    assert result['reason_codes'] == []
    summary['observed_pack_id'] = 'forged-pack'
    write(artifact, summary)
    with pytest.raises(ValueError):
        build_packet_gate_adapter_result(artifact_path=artifact, **trust)


@pytest.mark.parametrize('decision', ['deny', 'escalate', 'rewrite'])
def test_adapter_preserves_nonallow_gate_evidence_as_hold(tmp_path, decision):
    summary = load_object(ROOT / 'artifacts/mech_gate_summary.json')
    summary['authorization_decision'] = decision
    path = tmp_path / 'gate.json'
    write(path, summary)
    result = build_packet_gate_adapter_result(artifact_path=path)
    assert result['status'] == 'hold'
    assert result['reason_codes'] == ['authority.side_effect_not_authorized']


@pytest.mark.parametrize('decision', ['allow', 'deny', 'unknown', None])
def test_code_policy_evidence_is_never_an_execution_permission(tmp_path, decision):
    path = tmp_path / 'report.json'
    write(path, {'spec': 'glass_clerk_code_policy_report_v1', 'decision': decision,
                 'reason_codes': ['  ', '! Needs Review !', '!!!'], 'summary': 'source inspection'})
    result = build_packet_gate_adapter_result(artifact_path=path)
    assert result['status'] == ('hold' if decision in {'allow', 'deny'} else 'error')
    assert result['reason_codes'] == (['authority.code_policy_heuristic_evidence_only'] if decision == 'allow'
                                     else ['authority.needs_review', 'authority.unknown'])
    assert 'source inspection' in result['summary']


@pytest.mark.parametrize('existing', [False, True])
def test_receipt_attachment_retains_existing_evidence_and_deduplicates_only_matching_path(tmp_path, existing):
    source, dest, artifact = [tmp_path / name for name in ['receipt.json', 'output.json', 'gate.json']]
    report = {'id': 'glass_clerk_authority', 'path': str(artifact), 'status': 'hold', 'summary': 'review'}
    receipt = {'owner': 'preserved'}
    if existing:
        receipt['evidence'] = {'adapter_reports': [{'id': 'other', 'path': 'other.json'}, report]}
        receipt['adapter_results'] = [{'engine': 'other'}]
    write(source, receipt)
    adapter = {'status': 'hold', 'summary': 'review'}
    result = attach_adapter_result_to_receipt(receipt_path=source, adapter_result=adapter,
                                             output_path=dest, artifact_path=artifact)
    assert result['owner'] == 'preserved'
    assert result['evidence']['adapter_reports'] == ([{'id': 'other', 'path': 'other.json'}, report] if existing else [report])
    assert result['adapter_results'] == ([{'engine': 'other'}, adapter] if existing else [adapter])
    assert load_object(source) == receipt
    assert load_object(dest) == result
