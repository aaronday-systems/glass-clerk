from copy import deepcopy
from pathlib import Path

import pytest

from glass_clerk.core import Policy, stable_dumps, validate_form
from glass_clerk.control_proof import default_control_cases_path, load_control_cases, run_control_proof
from glass_clerk.policy_packs import default_packs_dir, load_pack, validate_with_pack
from glass_clerk.schema_validation import JSON_SCHEMA_DRAFT_2020_12, validate_json_schema
from glass_clerk.strict_json import StrictJSONError, load_object, write
from glass_clerk.verification import build_verification_result, validate_verification_result

ROOT = Path(__file__).resolve().parents[1]
PACK = 'vendor_onboarding_b_global_v1'


def test_required_fields_must_be_allowed_by_a_strict_policy():
    with pytest.raises(ValueError):
        Policy.from_inputs(['required'], ['different'])


@pytest.mark.parametrize('value', [float('nan'), '\ud800', 9007199254740992])
def test_programmatic_form_values_obey_json_contract(value):
    with pytest.raises(ValueError):
        validate_form('form', {'value': value}, Policy.from_inputs(strict_mode=False))


def test_form_field_and_reason_order_uses_utf16_order():
    keys = ['\ue000', '\U00010000']
    result = validate_form('form', dict.fromkeys(keys, 'value'), Policy.from_inputs())
    assert result['submitted_fields'] == keys[::-1]
    assert result['reasons'] == ['unknown_field:' + key for key in keys[::-1]]
    assert stable_dumps({'z': 1, 'a': 2}) == '{"a":2,"z":1}'


@pytest.mark.parametrize('patch', [
    {'required_fields': ['absent']},
    {'allowed_fields': ['company_name', 'company_name']},
    {'field_rules': {'absent': {'format': 'email'}}},
])
def test_pack_constraints_cannot_reference_unknown_or_duplicate_fields(tmp_path, patch):
    source = load_object(default_packs_dir() / (PACK + '.json'))
    write(tmp_path / 'pack.json', source | patch)
    with pytest.raises(ValueError):
        load_pack(PACK, tmp_path)


@pytest.mark.parametrize('stage', ['C', 'D'])
def test_later_stage_relaxed_packs_allow_extra_fields(tmp_path, stage):
    source = load_object(default_packs_dir() / (PACK + '.json'))
    source.update(stage=stage, strict_mode=False, required_fields=[], allowed_fields=[], field_rules={})
    write(tmp_path / 'pack.json', source)
    pack = load_pack(PACK, tmp_path)
    assert pack.stage == stage
    assert validate_with_pack(form_id=pack.form_id, fields={'extra': 'yes'}, pack=pack)['result']['decision'] == 'allow'


@pytest.mark.parametrize('first', [None, 42])
def test_one_absent_or_malformed_rule_does_not_skip_later_rules(tmp_path, first):
    source = load_object(default_packs_dir() / (PACK + '.json'))
    source.update(required_fields=[], allowed_fields=['a', 'b'],
                  field_rules={'a': {'format': 'email'}, 'b': {'format': 'email'}})
    write(tmp_path / 'pack.json', source)
    fields = {'b': 'invalid'}
    if first is not None:
        fields['a'] = first
    result = validate_with_pack(form_id=source['form_id'], fields=fields, pack=load_pack(PACK, tmp_path))['result']
    assert result['decision'] == 'deny'
    assert 'invalid_format:b:email' in result['reasons']


def test_abn_accepts_internal_whitespace():
    pack = load_pack('vendor_onboarding_b_au_v1')
    result = validate_with_pack(form_id=pack.form_id, pack=pack, fields={
        'company_name': 'Example', 'tax_id': '51 824 753 556', 'country_code': 'AU',
        'billing_email': 'ops@example.test'})
    assert result['result']['decision'] == 'allow'


def test_packaged_resource_names_are_portable_to_case_sensitive_filesystems():
    assert default_packs_dir().parts[-2:] == ('resources', 'policy_packs')
    assert default_control_cases_path(PACK).name == 'control_cases_vendor_onboarding_b_global_v1.json'
    with pytest.raises(ValueError):
        default_control_cases_path('  ')


@pytest.mark.parametrize('mutation', ['empty', 'duplicate', 'blank_pack', 'blank_form', 'string_reasons'])
def test_control_inputs_reject_ambiguous_cases(tmp_path, mutation):
    data = load_object(default_control_cases_path(PACK))
    if mutation == 'empty':
        data['cases'] = []
    elif mutation == 'duplicate':
        data['cases'] = [data['cases'][0], data['cases'][0]]
    elif mutation == 'string_reasons':
        data['cases'][0]['expected_reasons'] = ''
    else:
        data['pack_id' if mutation == 'blank_pack' else 'form_id'] = ' '
    path = tmp_path / 'cases.json'
    write(path, data)
    with pytest.raises(ValueError):
        load_control_cases(path)


@pytest.mark.parametrize('failure', ['false_allow', 'false_deny', 'reasons'])
def test_control_failures_accumulate_and_independently_fail_status(tmp_path, failure):
    data = load_object(default_control_cases_path(PACK))
    original = next(c for c in data['cases'] if c['expected_decision'] == ('allow' if failure == 'false_allow' else 'deny'))
    data['cases'] = []
    for index in range(2):
        case = deepcopy(original)
        case['id'] = f'case-{index}'
        if failure == 'reasons':
            case['expected_reasons'] = ['missing_required:not_in_form']
        else:
            case['expected_decision'] = 'deny' if failure == 'false_allow' else 'allow'
        data['cases'].append(case)
    path = tmp_path / 'cases.json'
    write(path, data)
    outputs = {key: tmp_path / key / ('nested/report.md' if key == 'output_md' else 'nested/report.json')
               for key in ['output_json', 'output_md', 'output_kpi_json']}
    report = run_control_proof(cases_file=path, **outputs)
    assert report['summary']['control_status'] == 'FAIL'
    assert report['summary']['cases_failed'] == 2
    assert report['summary']['false_allow'] == (2 if failure == 'false_allow' else 0)
    assert report['summary']['false_deny'] == (2 if failure == 'false_deny' else 0)
    assert all(path.is_file() for path in outputs.values())


def test_schema_enum_objects_are_values_and_nested_errors_have_locations():
    schema = {'$schema': JSON_SCHEMA_DRAFT_2020_12, 'enum': [{'business_key': 1}]}
    assert validate_json_schema({'business_key': 1}, schema) == []
    schema = {'$schema': JSON_SCHEMA_DRAFT_2020_12, 'type': 'object', 'properties': {
        'items': {'type': 'array', 'items': {'type': 'object', 'properties': {'value': {'type': 'integer'}}}}}}
    errors = validate_json_schema({'items': [{'value': 'wrong'}]}, schema)
    assert len(errors) == 1
    assert errors[0].startswith('$.items[0].value: ')


def test_schema_reports_all_unknown_keywords_and_disallows_external_dynamic_references():
    base = {'$schema': JSON_SCHEMA_DRAFT_2020_12}
    errors = validate_json_schema({}, base | {'unknown_a': True, 'unknown_b': False})
    assert len(errors) == 2
    errors = validate_json_schema({}, base | {'$dynamicRef': 'file:///nonexistent/schema.json'})
    assert len(errors) == 1
    assert 'only local fragment' in errors[0]


@pytest.mark.parametrize('schema_bad', [False, True])
def test_schema_validation_rejects_non_json_programmatic_values(schema_bad):
    schema = {'$schema': JSON_SCHEMA_DRAFT_2020_12}
    if schema_bad:
        schema['const'] = float('nan')
    with pytest.raises(StrictJSONError):
        validate_json_schema({} if schema_bad else float('nan'), schema)


@pytest.mark.parametrize('field', ['evidence_root_sha256', 'bundle_sha256', 'payment_leaf_sha256'])
def test_verification_hashes_reject_uppercase_x(field):
    result = build_verification_result(verified=True, checks=[], errors=[])
    result[field] = ['X' * 64] if field == 'payment_leaf_sha256' else 'X' * 64
    with pytest.raises(ValueError):
        validate_verification_result(result)


@pytest.mark.parametrize('error', [{'code': 'bad', 'path': '$', 'message': 'bad', 'extra': ''}, {}])
def test_verification_error_objects_require_exact_fields(error):
    result = build_verification_result(verified=False, checks=[], errors=[{'code': 'bad', 'path': '$', 'message': 'bad'}])
    result['errors'] = [error]
    with pytest.raises(ValueError):
        validate_verification_result(result)


def test_verification_check_id_cannot_be_empty():
    with pytest.raises(ValueError):
        build_verification_result(verified=True, checks=[{'id': '', 'ok': True, 'detail': ''}], errors=[])
