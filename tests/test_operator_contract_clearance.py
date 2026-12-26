import io
from pathlib import Path

import pytest

from glass_clerk import terminal
from glass_clerk.policy_packs import default_packs_dir
from glass_clerk.proof_spine_specimen import run_proof_spine_specimen
from glass_clerk.strict_json import load_object, sha256_hex, write
from glass_clerk.worked_example import run_worked_example_global_vendor_onboarding


def test_manual_terminal_defaults_and_explicit_controls_work_without_installed_packs(tmp_path):
    app = terminal.GlassClerkTerminal(packs_dir=tmp_path, stdout=io.StringIO())
    assert app.form_id == 'vendor-onboarding-v1'
    assert app.strict_mode is True
    assert app.required_fields == ['company_name', 'tax_id', 'country_code', 'billing_email']
    assert app.allowed_fields == app.required_fields + ['contact_name', 'payment_terms']
    assert app.last_result is None
    explicit = terminal.GlassClerkTerminal(packs_dir=tmp_path, form_id='custom', required_fields=['needed'],
        allowed_fields=['needed'], fields={'unexpected': 1}, stdout=io.StringIO())
    explicit.onecmd('validate')
    assert explicit.last_result['result']['reasons'] == ['missing_required:needed', 'unknown_field:unexpected']
    assert explicit.last_result['result_hash'] == sha256_hex(explicit.last_result['result'])
    explicit.onecmd('  set-required a, b , ,c')
    explicit.onecmd('  set-allowed a, b , ,c')
    assert explicit.required_fields == explicit.allowed_fields == ['a', 'b', 'c']
    explicit.onecmd('set-required ')
    assert explicit.required_fields == []


@pytest.mark.parametrize('token,expected', [('on', True), ('true', True), ('1', True),
                                          ('off', False), ('false', False), ('0', False)])
def test_terminal_strict_aliases_change_manual_validation(tmp_path, token, expected):
    app = terminal.GlassClerkTerminal(packs_dir=tmp_path, fields={'extra': 1},
        required_fields=[], allowed_fields=[], strict_mode=not expected, stdout=io.StringIO())
    app.onecmd('strict ' + token)
    app.onecmd('validate')
    assert app.strict_mode is expected
    assert app.last_result['result']['decision'] == ('deny' if expected else 'allow')


@pytest.mark.parametrize('pack_id', ['vendor_onboarding_b_global_v1', 'vendor_onboarding_b_v1', 'vendor_onboarding_b_au_v1'])
@pytest.mark.parametrize('explicit', [False, True])
def test_terminal_uses_supplied_pack_directory_for_automatic_and_explicit_selection(tmp_path, pack_id, explicit):
    source = load_object(default_packs_dir() / (pack_id + '.json'))
    source.update(required_fields=['custom'], allowed_fields=['custom'], field_rules={})
    write(tmp_path / 'custom.json', source)
    app = terminal.GlassClerkTerminal(packs_dir=tmp_path, active_pack_id=pack_id if explicit else '',
                                      fields={'custom': 'yes'}, stdout=io.StringIO())
    assert app.active_pack.pack_id == pack_id
    assert app.required_fields == app.allowed_fields == ['custom']
    app.onecmd('clear-pack')
    app.onecmd('use-pack ' + pack_id)
    assert app.allowed_fields == ['custom']
    app.onecmd('validate')
    assert app.last_result['result']['decision'] == 'allow'


def test_terminal_edit_accepts_complete_json_at_eof(tmp_path):
    app = terminal.GlassClerkTerminal(packs_dir=tmp_path, stdin=io.StringIO('{"custom":"value"}\n'), stdout=io.StringIO())
    app.onecmd('edit-fields')
    assert app.fields == {'custom': 'value'}


@pytest.mark.parametrize('stdin_tty,stdout_tty', [(False, True), (True, False), (True, True)])
def test_curses_requires_both_input_and_output_terminals(monkeypatch, stdin_tty, stdout_tty):
    monkeypatch.setenv('TERM', 'xterm')
    monkeypatch.setattr(terminal.os, 'isatty', lambda fd: {0: stdin_tty, 1: stdout_tty, 2: False}[fd])
    assert terminal._can_use_curses() is (stdin_tty and stdout_tty)


@pytest.mark.parametrize('variant', ['bad_preflight', 'tampered_output'])
def test_refused_specimen_preserves_structured_failure_artifacts_and_claim_limits(tmp_path, variant):
    out = tmp_path / 'new' / 'nested'
    summary = run_proof_spine_specimen(output_dir=out, variant=variant)
    assert summary['spec'] == 'proof_spine.specimen.v1'
    assert summary['variant'] == variant
    assert summary['artifacts_dir'] == '.'
    assert summary['final_packet']['path'] == 'final_packet.json'
    assert summary['summary']['path'] == 'summary.md'
    assert {p.name for p in out.iterdir()} == {'instruction.json', 'preflight_decision.json', 'action_result.json',
        'output_artifact.json', 'verification_result.json', 'authority_assertion.json',
        'postflight_decision.json', 'final_packet.json', 'summary.md'}
    post = load_object(out / 'postflight_decision.json')
    pre = load_object(out / 'preflight_decision.json')
    verification = load_object(out / 'verification_result.json')
    assert post['spec'] == 'proof_spine.postflight_decision.v1'
    assert post['gate'] == 'postflight'
    assert post['authority_decision'] is None
    assert all(e['path'] == '/checks/' + str(next(i for i, c in enumerate(verification['checks']) if c['id'] == e['code']))
               for e in verification['errors'])
    if variant == 'bad_preflight':
        assert pre['reason_code'] == 'FAIL_PREFLIGHT'
        assert post['reasons'] == pre['reasons']
        artifact = load_object(out / 'output_artifact.json')
        action = load_object(out / 'action_result.json')
        assert artifact['spec'] == 'proof_spine.agent_result_card.v1'
        assert artifact['artifact_id'] == 'agent_result_card_001'
        assert artifact['reason_code'] == 'FAIL_PREFLIGHT'
        assert artifact['claim_limits']['supported'] == []
        assert artifact['claim_limits']['not_supported']
        assert action == {'spec': 'proof_spine.action_result.v1', 'action_id': 'action_minimum_agent_handoff_001',
            'handler': 'deterministic_specimen_handler.v1', 'status': 'skipped', 'reason_code': 'FAIL_PREFLIGHT',
            'input_instruction_sha256': sha256_hex(load_object(out / 'instruction.json')), 'output_artifact_sha256': ''}


@pytest.mark.parametrize('exit_code,authorized', [(0, False), (6, True)])
def test_worked_example_requires_both_success_and_explicit_side_effect_authority(tmp_path, monkeypatch, exit_code, authorized):
    import json
    monkeypatch.setattr('glass_clerk.worked_example.run_mech_gate', lambda **kwargs: (exit_code,
        json.dumps({'reason_code': 'test', 'side_effect_authorized': authorized})))
    with pytest.raises(ValueError, match='MECH gate did not authorize'):
        run_worked_example_global_vendor_onboarding(output_dir=tmp_path)
