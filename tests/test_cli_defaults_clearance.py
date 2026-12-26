import json
from pathlib import Path

import pytest

from glass_clerk import cli
from glass_clerk.strict_json import load_object
from test_cli_dispatch_clearance import _invoke


@pytest.mark.parametrize('argv', [
    ['validate', '--fields', '{}'], ['validate-pack', '--pack', 'x', '--fields', '{}'],
    ['validate-pack', '--pack', 'x', '--form-id', 'x'], ['verification-contract-check'],
    ['worked-example-global-vendor-onboarding'], ['proof-spine-specimen'],
    ['mech-shadow', '--envelope-json', 'x', '--command-policy', 'unknown'],
    ['code-policy', '--path', 'x', '--policy', 'unknown'],
])
def test_cli_requires_identity_and_supported_policy_choices(argv):
    with pytest.raises(SystemExit) as caught:
        cli.build_parser().parse_args(argv)
    assert caught.value.code == 2


def test_cli_validate_relaxed_mode_has_no_invented_required_fields(monkeypatch, capsys):
    code, text = _invoke(monkeypatch, capsys, ['validate', '--form-id', 'form', '--fields', '{"extra":1}', '--no-strict'])
    assert code == 0
    result = json.loads(text)['result']
    assert result['decision'] == 'allow'
    assert result['strict_mode'] is False
    assert result['required_fields'] == result['allowed_fields'] == []


def test_terminal_cli_defaults_and_explicit_strict_reach_the_terminal(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(cli, 'run_terminal', lambda **kwargs: calls.append(kwargs) or 0)
    for suffix in [[], ['--strict']]:
        code, _ = _invoke(monkeypatch, capsys, ['terminal', *suffix])
        assert code == 0
    for call in calls:
        assert call['form_id'] == 'vendor-onboarding-v1'
        assert call['strict_mode'] is True
        assert call['required_fields'] == ['company_name', 'tax_id', 'country_code', 'billing_email']
        assert call['allowed_fields'] == call['required_fields'] + ['contact_name', 'payment_terms']
        assert call['fields'] is None
        assert call['active_pack_id'] == ''
        assert call['packs_dir'].parts[-2:] == ('resources', 'policy_packs')


def test_control_cli_defaults_use_global_cases_without_writing_reports(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(cli, 'run_control_proof', lambda **kwargs: calls.append(kwargs) or {'summary': {'control_status': 'PASS'}})
    assert _invoke(monkeypatch, capsys, ['control-proof'])[0] == 0
    call = calls[0]
    assert call['cases_file'].name == 'control_cases_vendor_onboarding_b_global_v1.json'
    assert call['cases_file'].is_file()
    assert all(call[key] is None for key in ['output_json', 'output_md', 'output_kpi_json'])


@pytest.mark.parametrize('explicit', [False, True])
def test_example_cli_dispatches_paths_and_pretty_output(monkeypatch, capsys, tmp_path, explicit):
    calls = []
    monkeypatch.setattr(cli, 'run_worked_example_global_vendor_onboarding', lambda **kwargs: calls.append(kwargs) or {'ok': True})
    args = ['worked-example-global-vendor-onboarding', '--output-dir', str(tmp_path), '--pretty']
    if explicit:
        args += ['--envelope-json', 'custom-envelope', '--cases-file', 'custom-cases', '--packs-dir', 'custom-packs']
    code, text = _invoke(monkeypatch, capsys, args)
    assert code == 0
    assert '\n  ' in text
    call = calls[0]
    assert call['output_dir'] == tmp_path
    if explicit:
        assert call['envelope_path'] == Path('custom-envelope')
        assert call['cases_file'] == Path('custom-cases')
        assert call['packs_dir'] == Path('custom-packs')
    else:
        assert call['envelope_path'].name == 'mech_task_envelope_vendor_onboarding_b_global_v1_worked_example.json'
        assert call['cases_file'].name == 'control_cases_vendor_onboarding_b_global_v1.json'
        assert call['packs_dir'] is None


def test_code_scan_cli_reports_findings_and_adapter_outputs(monkeypatch, capsys, tmp_path):
    source = tmp_path / 'source.py'
    source.write_text('\neval(command)\n', encoding='utf-8')
    report, adapter = tmp_path / 'report.json', tmp_path / 'adapter.json'
    code, text = _invoke(monkeypatch, capsys, ['code-policy', '--path', str(source), '--path', str(source),
        '--policy', 'no_new_injection_surface.v1', '--root', str(tmp_path),
        '--output-json', str(report), '--output-adapter-json', str(adapter), '--pretty'])
    assert code == 2
    assert '\n  ' in text
    payload = load_object(report)
    assert payload['policy_id'] == 'no_new_injection_surface.v1'
    assert payload['evidence_kind'] == 'bounded_syntactic_heuristic'
    assert payload['findings'][0]['line'] == 2
    assert load_object(adapter)['status'] == 'hold'


def test_mech_gate_cli_dispatches_a_missing_bundle_as_failure(monkeypatch, capsys, tmp_path):
    code, text = _invoke(monkeypatch, capsys, ['mech-gate', '--bundle-json', str(tmp_path / 'missing.json')])
    assert code != 0
    assert json.loads(text)['side_effect_authorized'] is False
