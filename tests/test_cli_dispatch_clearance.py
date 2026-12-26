from __future__ import annotations

import json
from pathlib import Path

import pytest

from glass_clerk import cli
from glass_clerk.strict_json import sha256_hex, write


DEMO_ENVELOPE = Path(__file__).resolve().parents[1] / 'demo/mech_task_envelope_vendor_onboarding_b_global_v1.json'


def _invoke(monkeypatch, capsys, argv):
    monkeypatch.setattr('sys.argv', ['glass-clerk', *argv])
    code = cli.main()
    return code, capsys.readouterr().out


@pytest.mark.parametrize('pretty', [False, True])
def test_validate_cli_reads_utf8_file_and_preserves_manual_policy(monkeypatch, capsys, tmp_path, pretty):
    fields = tmp_path / 'fields.json'
    write(fields, {'company': 'café', 'extra': 'ignored'})
    args = ['validate', '--form-id', 'custom-form', '--fields', '@' + str(fields),
            '--required', ' company, ,tax ', '--allowed', ' company, tax ', '--strict']
    if pretty:
        args.append('--pretty')
    code, text = _invoke(monkeypatch, capsys, args)
    payload = json.loads(text)
    assert code == 0
    result = payload['result']
    assert result['form_id'] == 'custom-form'
    assert result['required_fields'] == result['allowed_fields'] == ['company', 'tax']
    assert result['decision'] == 'deny'
    assert result['reasons'] == ['missing_required:tax', 'unknown_field:extra']
    assert result['normalized_fields']['company'] == 'café'
    assert payload['result_hash'] == sha256_hex(result)
    assert ('\n  ' in text) is pretty


@pytest.mark.parametrize('requested', [False, True])
@pytest.mark.parametrize('pretty', [False, True])
def test_shadow_cli_preserves_execution_controls_outputs_and_summary(monkeypatch, capsys, tmp_path, requested, pretty):
    seen = {}
    wrapper = {'status': 'failed' if requested else 'not_requested', 'details': {
        'requested': requested, 'exit_code': 7 if requested else None,
        'error_code': None if requested else 'no_command'}}
    verification = {'verified': not requested, 'gate': 'deny' if requested else 'allow'}
    pre_action = {'mech_decision': 'allow', 'task_id': 'TASK-CLI'}
    receipt = {'decision': 'allow', 'spec': 'DecisionReceipt_v2'}
    out = dict(action_wrapper_result=wrapper, verification_result=verification, pre_action_result=pre_action,
               decision_receipt=receipt, bound_bundle={'spec': 'fixture_bundle'})
    def flow(**kwargs):
        seen.update(kwargs)
        return out
    monkeypatch.setattr(cli, 'run_shadow_mech_flow', flow)
    names = ['envelope', 'packs', 'control', 'cases', 'pre', 'wrapper', 'verification', 'bundle']
    paths = {name: tmp_path / name for name in names}
    paths['envelope'].write_bytes(DEMO_ENVELOPE.read_bytes())
    argv = ['mech-shadow', '--envelope-json', str(paths['envelope']), '--packs-dir', str(paths['packs']),
        '--action-timeout-s', '3', '--enforce-blocking', '--command-policy', 'deny_all',
        '--allowed-command', 'tool "two words"', '--allowed-command', 'other argument',
        '--require-control-proof-artifact', '--control-proof-report-json', str(paths['control']),
        '--control-cases-file', str(paths['cases']), '--unsafe-capture-output-text',
        '--output-pre-action-json', str(paths['pre']), '--output-action-wrapper-json', str(paths['wrapper']),
        '--output-verification-json', str(paths['verification']), '--output-bound-bundle-json', str(paths['bundle'])]
    if requested:
        argv += ['--action-cmd', 'tool "two words"']
    if pretty:
        argv.append('--pretty')
    code, text = _invoke(monkeypatch, capsys, argv)
    assert code == (2 if requested else 0)
    assert seen == dict(envelope_path=paths['envelope'], packs_dir=paths['packs'],
        action_command='tool "two words"' if requested else '', action_timeout_s=3, enforce_blocking=True,
        command_policy_id='deny_all', allowed_command_prefixes=[['tool', 'two words'], ['other', 'argument']],
        require_control_proof_artifact=True, control_proof_report_path=paths['control'],
        control_cases_path=paths['cases'], unsafe_capture_output_text=True)
    assert json.loads(text) == dict(action_error_code=wrapper['details']['error_code'],
        action_exit_code=wrapper['details']['exit_code'], action_wrapper_status=wrapper['status'], decision='allow',
        decision_receipt_spec='DecisionReceipt_v2', gate=verification['gate'], mech_decision='allow',
        spec='glass_clerk_mech_shadow_summary_v2', task_id='TASK-CLI', verified=not requested)
    for name, value in [('pre', pre_action), ('wrapper', wrapper), ('verification', verification),
                        ('bundle', out['bound_bundle'])]:
        assert json.loads(paths[name].read_text()) == value
    assert ('\n  ' in text) is pretty


@pytest.mark.parametrize('status', ['pass', 'hold', 'error'])
def test_adapter_cli_preserves_trusted_inputs_and_receipt_destinations(monkeypatch, capsys, tmp_path, status):
    calls = []
    expected = {'status': status, 'reason_codes': ['fixture'], 'summary': 'fixture'}
    def adapter(**kwargs):
        calls.append(kwargs)
        return expected
    def attach(**kwargs):
        calls.append(kwargs)
    monkeypatch.setattr(cli, 'build_packet_gate_adapter_result', adapter)
    monkeypatch.setattr(cli, 'attach_adapter_result_to_receipt', attach)
    paths = {n: tmp_path / n for n in ['artifact', 'envelope', 'action', 'output', 'receipt', 'attached']}
    paths['envelope'].write_bytes(DEMO_ENVELOPE.read_bytes())
    write(paths['artifact'], {'bundle_path': 'bundle.json'})
    code, text = _invoke(monkeypatch, capsys, ['packet-gate-adapter', '--artifact-json', str(paths['artifact']),
        '--allowed-command', 'tool "two words"', '--trusted-envelope-json', str(paths['envelope']),
        '--trusted-action-result-json', str(paths['action']), '--output-json', str(paths['output']),
        '--receipt-json', str(paths['receipt']), '--output-receipt-json', str(paths['attached']), '--pretty'])
    assert code == (2 if status == 'error' else 0)
    assert json.loads(text) == expected
    assert json.loads(paths['output'].read_text()) == expected
    assert calls == [dict(artifact_path=paths['artifact'], trusted_allowed_commands=[['tool', 'two words']],
        trusted_envelope_path=paths['envelope'], trusted_action_result_path=paths['action']),
        dict(receipt_path=paths['receipt'], adapter_result=expected, output_path=paths['attached'],
             artifact_path=paths['artifact'])]


@pytest.mark.parametrize('valid', [False, True])
def test_schema_cli_reports_actual_validation_and_input_paths(monkeypatch, capsys, tmp_path, valid):
    verification = tmp_path / 'verification.json'
    schema = tmp_path / 'schema.json'
    write(verification, {'value': 1 if valid else 'wrong'})
    write(schema, {'$schema': 'https://json-schema.org/draft/2020-12/schema', 'type': 'object',
                   'properties': {'value': {'type': 'integer'}}})
    code, text = _invoke(monkeypatch, capsys, ['verification-contract-check',
        '--verification-json', str(verification), '--schema-json', str(schema)])
    payload = json.loads(text)
    assert code == (0 if valid else 2)
    assert payload['reason_code'] == ('PASS' if valid else 'FAIL')
    assert bool(payload['errors']) is (not valid)
    assert payload['verification_json'] == str(verification)
    assert payload['schema_json'] == str(schema)
    assert payload['mech_spec'] == 'glass_clerk_verification_contract_check_v1'


@pytest.mark.parametrize('command', ['terminal', 'list-packs', 'validate-pack', 'control-proof',
                                     'worked-example-global-vendor-onboarding', 'proof-spine-specimen'])
def test_parser_routes_supported_commands_with_explicit_paths(command, tmp_path):
    arguments = {
        'terminal': ['--pack', 'custom', '--fields', '{}', '--form-id', 'form', '--required', 'a',
                     '--allowed', 'a,b', '--packs-dir', 'packs', '--no-strict'],
        'list-packs': ['--packs-dir', 'packs', '--pretty'],
        'validate-pack': ['--pack', 'custom', '--fields', '{}', '--form-id', 'form', '--packs-dir', 'packs', '--pretty'],
        'control-proof': ['--cases-file', 'cases', '--packs-dir', 'packs', '--output-json', 'report',
                          '--output-md', 'markdown', '--output-kpi-json', 'kpi', '--pretty'],
        'worked-example-global-vendor-onboarding': ['--output-dir', 'output', '--envelope-json', 'envelope',
                                                   '--cases-file', 'cases', '--packs-dir', 'packs', '--pretty'],
        'proof-spine-specimen': ['--output-dir', 'output', '--pretty'],
    }
    args = cli.build_parser().parse_args([command, *arguments[command]])
    assert args.command == command
    assert callable(args.handler)
    for index, token in enumerate(arguments[command]):
        if not token.startswith('--'):
            continue
        field = token[2:].replace('-', '_')
        if token == '--no-strict':
            assert args.strict is False
        elif token == '--pretty':
            assert args.pretty is True
        else:
            assert getattr(args, field) == arguments[command][index + 1]
