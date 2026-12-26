import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from glass_clerk import terminal as t
from glass_clerk.policy_packs import load_pack
from glass_clerk.strict_json import write


def app_for(tmp_path, *, canonical=False):
    return t.GlassClerkTerminal(packs_dir=None if canonical else tmp_path, fields={'a': 'café'},
        required_fields=['a'], allowed_fields=['a', 'b'], form_id='custom', strict_mode=False,
        stdin=io.StringIO(), stdout=io.StringIO())


@pytest.mark.parametrize('canonical', [False, True])
def test_show_is_complete_machine_readable_current_state(tmp_path, canonical):
    app = app_for(tmp_path, canonical=canonical)
    assert app.onecmd('show') is None
    assert json.loads(app.stdout.getvalue()) == {
        'form_id': app.form_id, 'required_fields': app.required_fields, 'allowed_fields': app.allowed_fields,
        'strict_mode': app.strict_mode, 'fields': {'a': 'café'}, 'packs_dir': str(app.packs_dir),
        'active_pack_id': app.active_pack.pack_id if canonical else None,
        'policy_mode': 'canonical_pack' if canonical else 'manual', 'last_result_status': 'none'}


@pytest.mark.parametrize('canonical', [False, True])
def test_set_form_changes_only_manual_nonempty_identity(tmp_path, canonical):
    app = app_for(tmp_path, canonical=canonical);before=app.form_id
    app.onecmd('set-form  ')
    assert app.form_id == before
    app.onecmd('set-form  changed  ')
    assert app.form_id == (before if canonical else 'changed')


@pytest.mark.parametrize('contents', [None, '[]', '{bad', '{"a":1,"a":2}', '{"name":"café"}'])
def test_load_fields_replaces_only_with_valid_utf8_object(tmp_path, contents):
    app=app_for(tmp_path);path=tmp_path/'fields.json'
    app.onecmd('load-fields ')
    assert app.fields == {'a': 'café'}
    if contents is not None:path.write_text(contents,encoding='utf-8')
    app.onecmd('load-fields  '+str(path)+'  ')
    assert app.fields == ({'name':'café'} if contents=='{"name":"café"}' else {'a':'café'})
    assert app.stdout.getvalue().endswith('\n')


@pytest.mark.parametrize('canonical', [False, True])
def test_reset_restores_working_global_demo_and_discards_previous_result(tmp_path, canonical):
    app=app_for(tmp_path,canonical=canonical)
    app.last_result={'stale':True};app.fields={};app.form_id='changed';app.strict_mode=False
    app.onecmd('reset')
    assert app.form_id=='vendor-onboarding-v1'
    assert app.last_result is None
    assert app.strict_mode is True
    assert app.required_fields==['company_name','tax_id','country_code','billing_email']
    assert app.allowed_fields==app.required_fields+['contact_name','payment_terms']
    assert set(app.fields)==set(app.required_fields)
    assert app.fields['country_code']=='GB'
    assert (app.active_pack.pack_id if app.active_pack else None)==('vendor_onboarding_b_global_v1' if canonical else None)
    app.onecmd('validate')
    assert app.last_result['result']['decision']=='allow'


def test_list_packs_preserves_operator_metadata_and_custom_directory(tmp_path):
    pack=load_pack('vendor_onboarding_b_global_v1',t.default_packs_dir())
    source=t.default_packs_dir()/'vendor_onboarding_b_global_v1.json'
    (tmp_path/source.name).write_bytes(source.read_bytes())
    app=app_for(tmp_path);app.onecmd('list-packs')
    assert json.loads(app.stdout.getvalue())==[{'pack_id':pack.pack_id,'workflow':pack.workflow,
        'stage':pack.stage,'strict_mode':pack.strict_mode,'description':pack.description}]


@pytest.mark.parametrize('command', ['quit','exit','EOF'])
def test_terminal_exit_commands_end_the_loop(tmp_path,command):
    app=app_for(tmp_path)
    assert app.onecmd(command) is True
    assert isinstance(app.stdout.getvalue(),str)


@pytest.mark.parametrize('curses', [False, True])
def test_terminal_entrypoint_preserves_custom_configuration_and_exit_status(monkeypatch,tmp_path,curses):
    observed=[]
    def inspect(app):
        observed.append(app)
        assert app.form_id=='custom'
        assert app.required_fields==['a'] and app.allowed_fields==['a','b']
        assert app.fields=={'a':'value'} and app.strict_mode is False
        assert app.packs_dir==tmp_path and app.active_pack is None
        return 7
    monkeypatch.setattr(t,'_can_use_curses',lambda:curses)
    monkeypatch.setattr(t,'_run_curses_tui',inspect)
    monkeypatch.setattr(t.GlassClerkTerminal,'cmdloop',inspect)
    result=t.run_terminal(form_id='custom',required_fields=['a'],allowed_fields=['a','b'],fields={'a':'value'},
                          strict_mode=False,packs_dir=tmp_path,active_pack_id='')
    assert result==(7 if curses else 0)
    assert len(observed)==1


@pytest.mark.parametrize('raises', [False,True])
def test_command_capture_restores_output_even_on_failure(tmp_path,monkeypatch,raises):
    app=app_for(tmp_path);original=app.stdout
    def command(line):
        assert line=='specific command'
        app.stdout.write('first\nsecond\n')
        if raises:raise ValueError('failed')
    monkeypatch.setattr(app,'onecmd',command)
    if raises:
        with pytest.raises(ValueError):t._run_command_capture(app,'specific command')
    else:
        assert t._run_command_capture(app,'specific command')==['first','second']
    assert app.stdout is original
    assert original.getvalue()==''


def test_empty_command_output_still_produces_a_status_line(tmp_path,monkeypatch):
    app=app_for(tmp_path)
    monkeypatch.setattr(app,'onecmd',lambda line:None)
    lines=t._run_command_capture(app,'command')
    assert len(lines)==1 and 'command' in lines[0]


@pytest.mark.parametrize('key,pack_id', [('use_pack_a','vendor_onboarding_a_v1'),
    ('use_pack_b_global','vendor_onboarding_b_global_v1'),('use_pack_b_us','vendor_onboarding_b_v1'),
    ('use_pack_b_au','vendor_onboarding_b_au_v1')])
def test_menu_pack_choices_activate_the_named_policy(tmp_path,key,pack_id):
    app=app_for(tmp_path,canonical=True);state=t.TuiState()
    assert t._menu_action(app,state,key) is False
    assert app.active_pack.pack_id==pack_id
    assert state.output_lines


def test_menu_actions_operate_on_real_state_and_save_to_selected_path(tmp_path,monkeypatch):
    app=app_for(tmp_path,canonical=True);state=t.TuiState()
    assert t._menu_action(app,state,'clear_pack') is False
    assert app.active_pack is None
    for expected in [False,True]:
        assert t._menu_action(app,state,'toggle_strict') is False
        assert app.strict_mode is expected
    app.fields={'company_name':'example','tax_id':'TAX-1','country_code':'GB','billing_email':'a@example.org'}
    assert t._menu_action(app,state,'validate') is False
    assert app.last_result['result']['decision']=='allow' and state.active_tab==1
    assert json.loads('\n'.join(state.output_lines))==app.last_result
    assert t._menu_action(app,state,'show') is False
    assert json.loads('\n'.join(state.output_lines))['fields']==app.fields and state.active_tab==1
    path=tmp_path/'saved/result.json';monkeypatch.setattr(t,'SAVE_LAST_PATH',path)
    assert t._menu_action(app,state,'save_last') is False
    assert json.loads(path.read_text())==app.last_result
    assert t._menu_action(app,state,'reset') is False
    assert app.last_result is None and app.active_pack.pack_id=='vendor_onboarding_b_global_v1'
    assert t._menu_action(app,state,'quit') is True
    assert t._menu_action(app,state,'unknown') is False


def test_state_pane_shows_actual_controls_fields_decision_and_hash(tmp_path):
    app=app_for(tmp_path)
    text='\n'.join(t._state_lines(app))
    for value in ['custom','False','none',str(tmp_path),'a: café','required_fields:','allowed_fields:']:
        assert value in text
    app.onecmd('validate')
    text='\n'.join(t._state_lines(app))
    assert 'last_result.decision: allow' in text
    assert 'last_result.form_id: custom' in text
    assert app.last_result['result_hash'] in text
