from __future__ import annotations

import pytest

from glass_clerk.schema_validation import JSON_SCHEMA_DRAFT_2020_12, validate_json_schema


def test_schema_formats_are_enforced_and_unknown_formats_fail_closed() -> None:
    schema = {"$schema": JSON_SCHEMA_DRAFT_2020_12, "type": "string", "format": "ipv4"}
    assert validate_json_schema("192.0.2.1", schema) == []
    assert validate_json_schema("999.0.0.1", schema)
    schema["format"] = "made-up-format"
    assert "unsupported JSON Schema format" in validate_json_schema("anything", schema)[0]


@pytest.mark.parametrize("keyword", ["$defs", "dependentSchemas", "patternProperties", "properties",
    "allOf", "anyOf", "oneOf", "prefixItems", "additionalProperties", "contains", "contentSchema",
    "else", "if", "items", "not", "propertyNames", "then", "unevaluatedItems", "unevaluatedProperties"])
def test_unknown_keywords_are_rejected_even_in_unused_subschemas(keyword: str) -> None:
    child = {"madeUpConstraint": True}
    if keyword in {"$defs", "dependentSchemas", "patternProperties", "properties"}:
        value, location = {"x": child}, f"$.{keyword}.x.madeUpConstraint"
    elif keyword in {"allOf", "anyOf", "oneOf", "prefixItems"}:
        value, location = [child], f"$.{keyword}[0].madeUpConstraint"
    else:
        value, location = child, f"$.{keyword}.madeUpConstraint"
    errors = validate_json_schema({}, {"$schema": JSON_SCHEMA_DRAFT_2020_12, keyword: value})
    assert errors == [f"{location}: unsupported JSON Schema keyword"]


def test_schema_local_refs_boolean_schemas_and_array_error_locations() -> None:
    schema = {
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "$defs": {"text": {"type": "string"}},
        "type": "array",
        "prefixItems": [{"$ref": "#/$defs/text"}, {"type": "integer"}],
        "items": True,
    }
    assert validate_json_schema(["valid"], schema) == []
    errors = validate_json_schema([42, "forbidden"], schema)
    assert len(errors) == 2
    assert errors[0].startswith("$[0]:")
    assert errors[1].startswith("$[1]:")
    schema["prefixItems"] = [True, False]
    assert validate_json_schema([42], schema) == []
    assert validate_json_schema([42, "forbidden"], schema)


@pytest.mark.parametrize("schema", [{}, {"$schema": "http://json-schema.org/draft-07/schema#"},
    {"$schema": JSON_SCHEMA_DRAFT_2020_12, "type": "not-a-type"}])
def test_missing_unsupported_or_malformed_schema_is_rejected(schema: dict) -> None:
    assert validate_json_schema("anything", schema)
