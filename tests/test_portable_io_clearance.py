import os
from pathlib import Path
import subprocess
import sys

import pytest

from glass_clerk.control_proof import default_control_cases_path
from glass_clerk.worked_example import default_control_cases_file, default_worked_example_envelope
from glass_clerk.strict_json import load_object, write
from glass_clerk.policy_packs import default_packs_dir, load_pack, validate_with_pack
from glass_clerk.ae_intake import derive_intake_fields_from_ae_verification


@pytest.mark.parametrize('mode', ['strict', 'cli', 'scan', 'control', 'example'])
def test_text_artifacts_use_utf8_even_when_process_locale_is_ascii(tmp_path, mode):
    script = r'''
import json, locale, sys
from pathlib import Path
from glass_clerk.strict_json import load_object, write
from glass_clerk import cli
from glass_clerk.code_policy import scan_no_new_injection_surface
from glass_clerk.control_proof import default_control_cases_path, run_control_proof
from glass_clerk.worked_example import default_worked_example_envelope, run_worked_example_global_vendor_onboarding
root=Path(sys.argv[1]);mode=sys.argv[2];text='caf\u00e9'
if mode=='strict':
 path=root/'new/nested/value.json';write(path,{'value':text});assert load_object(path)=={'value':text}
elif mode=='cli':
 path=root/'fields.json';path.write_text(json.dumps({'value':text},ensure_ascii=False),encoding='utf-8')
 sys.argv=['glass-clerk','validate','--form-id','form','--fields','@'+str(path),'--no-strict']
 assert cli.main()==0
elif mode=='scan':
 path=root/'source.js';path.write_text('// '+text+'\neval(x)',encoding='utf-8')
 result=scan_no_new_injection_surface(paths=[path]);assert len(result['findings'])==1;assert result['unreadable']==[]
elif mode=='control':
 payload=load_object(default_control_cases_path('vendor_onboarding_b_global_v1'));payload['cases'][0]['id']=text
 path=root/'cases.json';write(path,payload)
 run_control_proof(cases_file=path,output_json=None,output_md=root/'report.md',output_kpi_json=None)
 assert text in (root/'report.md').read_text(encoding='utf-8')
else:
 envelope=load_object(default_worked_example_envelope());envelope['fields']['company_name']=text
 path=root/'envelope.json';write(path,envelope)
 out=root/'new/nested';run_worked_example_global_vendor_onboarding(output_dir=out,envelope_path=path)
 assert text in (out/'worked_example_summary.md').read_text(encoding='utf-8')
 assert {'control_proof_report.md','kpi_dashboard.json','worked_example_summary.md'} <= {p.name for p in out.iterdir()}
'''
    # Encode all subprocess source as ASCII so its input does not depend on the locale being tested.
    env = dict(os.environ, LC_ALL='C', PYTHONUTF8='0', PYTHONCOERCECLOCALE='0', PYTHONIOENCODING='utf-8')
    result = subprocess.run([sys.executable, '-c', script, str(tmp_path), mode], env=env,
                            capture_output=True, text=True, encoding='utf-8', timeout=15)
    assert result.returncode == 0, result.stderr


def test_packaged_resource_components_have_portable_exact_names():
    assert default_control_cases_path('vendor_onboarding_b_global_v1').parts[-3:] == (
        'resources', 'control_cases', 'control_cases_vendor_onboarding_b_global_v1.json')
    assert default_control_cases_file().name == 'control_cases_vendor_onboarding_b_global_v1.json'
    assert default_worked_example_envelope().parts[-3:] == ('resources', 'examples',
        'mech_task_envelope_vendor_onboarding_b_global_v1_worked_example.json')


@pytest.mark.parametrize('field', ['pack_id', 'form_id'])
def test_control_identity_cannot_have_surrounding_whitespace(tmp_path, field):
    from glass_clerk.control_proof import load_control_cases
    payload = load_object(default_control_cases_path('vendor_onboarding_b_global_v1'))
    payload[field] += ' '
    write(tmp_path / 'cases.json', payload)
    with pytest.raises(ValueError):
        load_control_cases(tmp_path / 'cases.json')


def test_duplicate_pack_field_names_cannot_be_hidden_by_other_constraints(tmp_path):
    payload = load_object(default_packs_dir() / 'vendor_onboarding_b_global_v1.json')
    payload['allowed_fields'].append(payload['allowed_fields'][0])
    write(tmp_path / 'pack.json', payload)
    with pytest.raises(ValueError):
        load_pack(payload['pack_id'], tmp_path)


def test_null_rule_value_does_not_stop_later_rules_and_reason_order_is_utf16(tmp_path):
    payload = load_object(default_packs_dir() / 'vendor_onboarding_b_global_v1.json')
    keys = ['a', '\U00010000', '\ue000']
    payload.update(required_fields=[], allowed_fields=keys, field_rules={key: {'format': 'email'} for key in keys})
    write(tmp_path / 'pack.json', payload)
    result = validate_with_pack(form_id=payload['form_id'], fields={keys[0]: None, keys[1]: 'bad', keys[2]: 'bad'},
                               pack=load_pack(payload['pack_id'], tmp_path))['result']
    assert result['reasons'] == ['invalid_format:' + key + ':email' for key in keys[1:]]
