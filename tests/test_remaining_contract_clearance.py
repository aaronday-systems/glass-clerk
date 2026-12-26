from copy import deepcopy
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from glass_clerk import cli, terminal
from glass_clerk import mech_integration as mech
from glass_clerk.code_policy import scan_no_new_injection_surface
from glass_clerk.packet_gate_adapter import build_packet_gate_adapter_result, attach_adapter_result_to_receipt
from glass_clerk.strict_json import load_object, write
from test_bound_action_states import ROOT
from test_cli_dispatch_clearance import _invoke


def test_bridge_reports_all_independent_verification_failures_with_machine_paths():
    bundle = load_object(ROOT / 'artifacts/mech_bound_bundle.json')
    report = deepcopy(bundle['control_proof']['payload'])
    wrapper = deepcopy(bundle['action_wrapper']['payload'])
    cases = deepcopy(bundle['control_proof']['cases_payload'])
    report['summary'].update(false_allow=1, control_status='FAIL', pack_id='different')
    cases.update(pack_id='different', form_id='different')
    wrapper['status'] = 'failed'
    wrapper['details'].update(command=['tool'], exit_code=7, resolved_executable_path=None)
    result = mech.build_verification_result_bridge(task_envelope=bundle['envelope']['payload'],
        pre_action_result=bundle['pre_action']['payload'], action_wrapper_result=wrapper,
        decision_receipt=bundle['receipt']['payload'], control_proof_report=report, control_cases_payload=cases)
    assert result['verified'] is False
    assert {(e['code'], e['path']) for e in result['errors']} == {
        ('false_allow_nonzero', '/summary/false_allow'), ('control_status_not_pass', '/summary/control_status'),
        ('control_proof_pack_mismatch', '/summary/pack_id'), ('control_cases_pack_mismatch', '/control_cases/pack_id'),
        ('control_cases_form_mismatch', '/control_cases/form_id'), ('action_not_completed', '/action_wrapper_result/status'),
        ('action_exit_nonzero', '/action_wrapper_result/details/exit_code'),
        ('resolved_executable_missing', '/action_wrapper_result/details/resolved_executable_path')}
    report['summary']['pack_id'] = ''
    with pytest.raises(ValueError):
        mech.build_verification_result_bridge(task_envelope=bundle['envelope']['payload'],
            pre_action_result=bundle['pre_action']['payload'], action_wrapper_result=wrapper,
            decision_receipt=bundle['receipt']['payload'], control_proof_report=report, control_cases_payload=cases)


@pytest.mark.parametrize('decision', ['deny', 'escalate', 'rewrite'])
def test_failed_gate_adapter_preserves_authorization_reason(tmp_path, decision):
    summary = load_object(ROOT / 'artifacts/mech_gate_summary.json')
    summary.update(gate_decision='FAIL', reason_code='FAIL_EXECUTION', authorization_decision=decision)
    path = tmp_path / 'gate.json'; write(path, summary)
    result = build_packet_gate_adapter_result(artifact_path=path)
    assert result['status'] == 'hold'
    assert result['reason_codes'] == ['authority.authorization_decision_' + decision]


@pytest.mark.parametrize('patch,reason', [({}, 'authority.error'), ({'decision': 'deny'}, 'authority.deny'),
    ({'reason_codes': [' ', '']}, 'authority.error'), ({'mech_decision': 'require_approval'}, 'authority.require_approval')])
def test_adapter_without_reported_reasons_uses_state_fallback(tmp_path, patch, reason):
    path = tmp_path / 'code.json';write(path, {'spec': 'glass_clerk_code_policy_report_v1', **patch})
    result = build_packet_gate_adapter_result(artifact_path=path)
    assert result['reason_codes'] == [reason]


def test_receipt_adds_new_report_alongside_unrelated_evidence(tmp_path):
    source, output, artifact = [tmp_path / name for name in ['receipt.json', 'new.json', 'artifact.json']]
    write(source, {'evidence': {'adapter_reports': [{'path': 'other'}]}})
    result = attach_adapter_result_to_receipt(receipt_path=source, output_path=output, artifact_path=artifact,
                                              adapter_result={'status': 'hold', 'summary': 'new'})
    assert [r['path'] for r in result['evidence']['adapter_reports']] == ['other', str(artifact)]


@pytest.mark.parametrize('hazard', [False, True])
def test_scan_summary_agrees_with_findings_outside_a_missing_display_root(tmp_path, hazard):
    source = tmp_path / 'source.js';source.write_text('eval(value)' if hazard else 'const value=1;')
    result = scan_no_new_injection_surface(paths=[source], root=tmp_path / 'missing-root')
    assert result['files_scanned'] == [str(source)]
    assert isinstance(result['summary'], str)
    assert ('Found 1' in result['summary']) if hazard else ('No injection-surface hazards' in result['summary'])
    if hazard:
        assert result['findings'][0]['summary']
        write(tmp_path / 'report.json', result)
        adapter = build_packet_gate_adapter_result(artifact_path=tmp_path / 'report.json')
        assert 'no_new_injection_surface.v1' in adapter['summary']
    missing = scan_no_new_injection_surface(paths=[tmp_path / 'absent'])
    assert 'could not be scanned' in missing['summary']


def test_terminal_manual_allowlist_and_error_paths_are_usable(tmp_path):
    output = io.StringIO()
    app = terminal.GlassClerkTerminal(packs_dir=tmp_path, required_fields=['a'], allowed_fields=['a'],
                                      fields={'a': 1}, stdout=output)
    app.onecmd('validate')
    assert app.last_result['result']['decision'] == 'allow'
    assert output.getvalue().endswith('\n')
    assert 'XX' not in output.getvalue()
    for command in ['strict invalid', 'save-last', 'use-pack', 'use-pack absent']:
        app.onecmd(command)
    app.last_result = None
    app.onecmd('save-last ' + str(tmp_path / 'missing.json'))
    assert not (tmp_path / 'missing.json').exists()
    app.fields = {'': 1}; app.onecmd('validate')
    app.stdin = io.StringIO('not json\n.\n'); app.onecmd('edit-fields')
    app.stdin = io.StringIO('.\n'); app.onecmd('edit-fields')
    assert 'error:' in output.getvalue()


def test_curses_wrapper_routes_screen_and_preserves_fallback_success(monkeypatch):
    screen, app = object(), SimpleNamespace(cmdloop=lambda: None)
    calls = []
    def main(actual_screen, actual_app):
        calls.append((actual_screen, actual_app));return 7
    monkeypatch.setattr(terminal, '_curses_main', main)
    monkeypatch.setattr(terminal.curses, 'wrapper', lambda fn: fn(screen))
    assert terminal._run_curses_tui(app) == 7
    assert calls == [(screen, app)]
    def unavailable(fn):
        raise terminal.curses.error('terminal unavailable')
    monkeypatch.setattr(terminal.curses, 'wrapper', unavailable)
    assert terminal._run_curses_tui(app) == 0


def test_allowlist_canonical_order_handles_escaped_argv():
    assert mech.normalize_command_allowlist(allowed_commands=[['\n'], ['A']]) == [['A'], ['\n']]


def test_cli_optional_output_and_trust_defaults_do_not_create_paths(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    calls = []
    def flow(**kwargs):
        calls.append(kwargs)
        return {'action_wrapper_result': {'status': 'succeeded', 'details': {'requested': True, 'exit_code': 0, 'error_code': None}},
                'verification_result': {'verified': True, 'gate': 'allow'},
                'pre_action_result': {'mech_decision': 'allow', 'task_id': 'task'},
                'decision_receipt': {'decision': 'allow', 'spec': 'DecisionReceipt_v2'}, 'bound_bundle': {}}
    monkeypatch.setattr(cli, 'run_shadow_mech_flow', flow)
    code, _ = _invoke(monkeypatch, capsys, ['mech-shadow', '--envelope-json', 'envelope', '--command-policy', 'explicit'])
    assert code == 0
    assert calls[0]['control_proof_report_path'] is calls[0]['control_cases_path'] is None
    assert list(tmp_path.iterdir()) == []
    def adapter(**kwargs):
        assert kwargs['trusted_envelope_path'] is kwargs['trusted_action_result_path'] is None
        return {'status': 'hold', 'summary': 'test'}
    monkeypatch.setattr(cli, 'build_packet_gate_adapter_result', adapter)
    code, text = _invoke(monkeypatch, capsys, ['packet-gate-adapter', '--artifact-json', 'artifact', '--pretty'])
    assert code == 0
    assert '\n  ' in text
    assert list(tmp_path.iterdir()) == []


def test_cli_verification_requires_input_even_when_schema_is_present():
    with pytest.raises(SystemExit) as caught:
        cli.build_parser().parse_args(['verification-contract-check', '--schema-json', 'schema'])
    assert caught.value.code == 2
