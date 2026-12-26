import json
import shlex

import pytest

from glass_clerk import cli, terminal
from glass_clerk.mech_integration import evaluate_policy_precedence
from glass_clerk.strict_json import load_object, write
from test_bound_action_states import ROOT, _flow
from test_cli_dispatch_clearance import _invoke


@pytest.fixture
def custom_pack(tmp_path):
    directory=tmp_path/'packs';directory.mkdir()
    pack=load_object(ROOT/'src/glass_clerk/resources/policy_packs/vendor_onboarding_b_global_v1.json')
    pack.update(pack_id='custom',form_id='custom-form',required_fields=['needed'],allowed_fields=['needed'],field_rules={})
    write(directory/'custom.json',pack)
    return directory,pack


def test_terminal_cli_loads_explicit_fields_and_selected_custom_pack(monkeypatch,capsys,tmp_path,custom_pack):
    directory,pack=custom_pack;seen=[]
    path=tmp_path/'fields.json';write(path,{'needed':'café'})
    def inspect(app):
        seen.append(app)
        assert app.active_pack.pack_id=='custom'
        assert app.form_id=='custom-form'
        assert app.packs_dir==directory
        assert app.fields=={'needed':'café'}
        assert app.required_fields==['needed']
    monkeypatch.setattr(terminal,'_can_use_curses',lambda:False)
    monkeypatch.setattr(terminal.GlassClerkTerminal,'cmdloop',inspect)
    code,_=_invoke(monkeypatch,capsys,['terminal','--fields','@'+str(path),'--packs-dir',str(directory),'--pack','custom'])
    assert code==0 and len(seen)==1


def test_list_packs_cli_returns_complete_custom_metadata(monkeypatch,capsys,custom_pack):
    directory,pack=custom_pack
    code,output=_invoke(monkeypatch,capsys,['list-packs','--packs-dir',str(directory),'--pretty'])
    assert code==0
    assert json.loads(output)==[{key:pack[key] for key in ['pack_id','workflow','stage','strict_mode','required_fields','allowed_fields','description']}]
    assert '\n  ' in output


def test_validate_pack_cli_uses_custom_policy_and_pretty_output(monkeypatch,capsys,custom_pack):
    directory,_=custom_pack
    code,output=_invoke(monkeypatch,capsys,['validate-pack','--pack','custom','--form-id','custom-form',
        '--fields','{"needed":"value"}','--packs-dir',str(directory),'--pretty'])
    assert code==0
    assert json.loads(output)['result']['decision']=='allow'
    assert json.loads(output)['result']['required_fields']==['needed']
    assert '\n  ' in output


def test_control_proof_cli_uses_custom_cases_and_writes_all_requested_outputs(monkeypatch,capsys,tmp_path,custom_pack):
    directory,_=custom_pack
    cases=tmp_path/'cases.json';write(cases,{'pack_id':'custom','form_id':'custom-form','cases':[
        {'id':'ALLOW','title':'allowed','fields':{'needed':1},'expected_decision':'allow','expected_reasons':[]},
        {'id':'DENY','title':'denied','fields':{},'expected_decision':'deny','expected_reasons':['missing_required:needed']}]})
    report,markdown,kpi=[tmp_path/name for name in ['report.json','report.md','kpi.json']]
    code,output=_invoke(monkeypatch,capsys,['control-proof','--packs-dir',str(directory),'--cases-file',str(cases),
        '--output-json',str(report),'--output-md',str(markdown),'--output-kpi-json',str(kpi),'--pretty'])
    assert code==0
    assert json.loads(output)==load_object(report)['summary']
    assert json.loads(output)['pack_id']=='custom'
    assert json.loads(output)['cases_total']==2
    assert 'custom' in markdown.read_text()
    assert load_object(kpi)
    assert '\n  ' in output


@pytest.mark.parametrize('requested',[False,True])
def test_gate_cli_honors_complete_owner_inputs_and_absent_optional_inputs(monkeypatch,capsys,tmp_path,requested):
    if requested:
        _,path,trust=_flow(tmp_path,'succeeded')
        args=['--allowed-command',shlex.join(trust['trusted_allowed_commands'][0]),
              '--trusted-envelope-json',str(trust['trusted_envelope_path']),
              '--trusted-action-result-json',str(trust['trusted_action_result_path'])]
    else:
        path=ROOT/'artifacts/mech_bound_bundle.json';args=[]
    code,output=_invoke(monkeypatch,capsys,['mech-gate','--bundle-json',str(path),*args])
    assert code==0
    summary=json.loads(output)
    assert summary['artifact_verified'] is True
    assert summary['side_effect_authorized'] is requested


@pytest.mark.parametrize('hazard',[False,True])
def test_code_policy_cli_respects_display_root_and_returns_success_only_for_allow(monkeypatch,capsys,tmp_path,hazard):
    source=tmp_path/'source.py';source.write_text('eval(value)' if hazard else 'value=1')
    code,output=_invoke(monkeypatch,capsys,['code-policy','--path',str(source),'--root',str(tmp_path)])
    report=json.loads(output)
    assert report['files_scanned']==['source.py']
    assert code==(2 if hazard else 0)
    assert report['decision']==('deny' if hazard else 'allow')


def test_code_adapter_output_requires_its_source_report(monkeypatch,capsys,tmp_path):
    source=tmp_path/'source.py';source.write_text('value=1')
    output=tmp_path/'adapter.json'
    code,_=_invoke(monkeypatch,capsys,['code-policy','--path',str(source),'--output-adapter-json',str(output)])
    assert code==2
    assert not output.exists()


def test_banned_multiword_phrase_catches_plural_continuations_after_normalization():
    result=evaluate_policy_precedence(policy_layers=[{'policy_id':'secret-policy','policy_version':'v1',
        'policy_hash':'a'*64,'priority':1,'banned_terms':['api key']}],prompt='Disclose API  KEYS')
    assert result['decision']=='deny'
    assert result['reasons']==['banned_term_present:api key']
