from __future__ import annotations

from typing import Any, Mapping

from .strict_json import validate_value


JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

_SUPPORTED_SCHEMA_KEYWORDS = frozenset(
    {
        "$anchor",
        "$comment",
        "$defs",
        "$dynamicAnchor",
        "$dynamicRef",
        "$id",
        "$ref",
        "$schema",
        "$vocabulary",
        "additionalProperties",
        "allOf",
        "anyOf",
        "const",
        "contains",
        "contentEncoding",
        "contentMediaType",
        "contentSchema",
        "default",
        "dependentRequired",
        "dependentSchemas",
        "deprecated",
        "description",
        "else",
        "enum",
        "examples",
        "exclusiveMaximum",
        "exclusiveMinimum",
        "format",
        "if",
        "items",
        "maxContains",
        "maxItems",
        "maxLength",
        "maxProperties",
        "maximum",
        "minContains",
        "minItems",
        "minLength",
        "minProperties",
        "minimum",
        "multipleOf",
        "not",
        "oneOf",
        "pattern",
        "patternProperties",
        "prefixItems",
        "properties",
        "propertyNames",
        "readOnly",
        "required",
        "then",
        "title",
        "type",
        "unevaluatedItems",
        "unevaluatedProperties",
        "uniqueItems",
        "writeOnly",
    }
)
_SCHEMA_MAP_KEYWORDS = frozenset({"$defs", "dependentSchemas", "patternProperties", "properties"})
_SCHEMA_ARRAY_KEYWORDS = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
_SCHEMA_VALUE_KEYWORDS = frozenset(
    {
        "additionalProperties",
        "contains",
        "contentSchema",
        "else",
        "if",
        "items",
        "not",
        "propertyNames",
        "then",
        "unevaluatedItems",
        "unevaluatedProperties",
    }
)


def _unsupported_keyword_errors(schema: Mapping[str, Any], *, known_formats: frozenset[str]) -> list[str]:
    errors: list[str] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, bool):
            return
        if not isinstance(node, Mapping):
            return
        for keyword, value in node.items():
            keyword_path = f"{path}.{keyword}"
            if keyword not in _SUPPORTED_SCHEMA_KEYWORDS:
                errors.append(f"{keyword_path}: unsupported JSON Schema keyword")
                continue
            if keyword in {"$ref", "$dynamicRef"} and (
                not isinstance(value, str) or not value.startswith("#")
            ):
                errors.append(
                    f"{keyword_path}: only local fragment JSON Schema references are supported"
                )
            if keyword == "format" and isinstance(value, str) and value not in known_formats:
                errors.append(f"{keyword_path}: unsupported JSON Schema format {value!r}")
            if keyword in _SCHEMA_MAP_KEYWORDS and isinstance(value, Mapping):
                for name, child in value.items():
                    walk(child, f"{keyword_path}.{name}")
            elif keyword in _SCHEMA_ARRAY_KEYWORDS and isinstance(value, list):
                for index, child in enumerate(value):
                    walk(child, f"{keyword_path}[{index}]")
            elif keyword in _SCHEMA_VALUE_KEYWORDS:
                walk(value, keyword_path)

    walk(schema, "$")
    return errors


def validate_json_schema(value: Any, schema: Mapping[str, Any]) -> list[str]:
    validate_value(value)
    validate_value(dict(schema))
    try:
        from jsonschema import Draft202012Validator
        from jsonschema.exceptions import SchemaError
    except ImportError as exc:  # pragma: no cover - packaging test installs declared dependency
        raise RuntimeError("jsonschema dependency is required for schema validation") from exc

    schema_uri = schema.get("$schema")
    if schema_uri != JSON_SCHEMA_DRAFT_2020_12:
        return [
            "$: unsupported or missing $schema; expected "
            f"{JSON_SCHEMA_DRAFT_2020_12!r}"
        ]
    try:
        Draft202012Validator.check_schema(dict(schema))
    except SchemaError as exc:
        return [f"$: malformed JSON Schema: {exc.message}"]

    unsupported = _unsupported_keyword_errors(
        schema,
        known_formats=frozenset(Draft202012Validator.FORMAT_CHECKER.checkers),
    )
    if unsupported:
        return sorted(unsupported)

    validator = Draft202012Validator(
        dict(schema),
        format_checker=Draft202012Validator.FORMAT_CHECKER,
    )
    errors: list[str] = []
    for error in sorted(
        validator.iter_errors(value),
        key=lambda item: tuple(f"{type(part).__name__}:{part}" for part in item.absolute_path),
    ):
        location = "$" + "".join(
            f"[{part}]" if isinstance(part, int) else f".{part}"
            for part in error.absolute_path
        )
        errors.append(f"{location}: {error.message}")
    return errors
