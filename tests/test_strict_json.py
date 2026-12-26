from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from glass_clerk.strict_json import StrictJSONError, canonical_dumps, loads, pretty_dumps, validate_value


BAD_JSON = [
    '{"a":1,"a":2}',
    '{"a":1," a ":2}',
    '{"x":NaN}',
    '{"x":Infinity}',
    '{"x":1e400}',
    '{"x":9007199254740992}',
    '{"x":9007199254740992.0}',
    '{"x":"\\ud800"}',
]


@pytest.mark.parametrize("raw", BAD_JSON)
def test_python_strict_json_rejects_cross_language_invalid_domain(raw: str) -> None:
    with pytest.raises((StrictJSONError, ValueError)):
        loads(raw)


def test_browser_and_python_strict_json_contract_tests_pass() -> None:
    root = Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        ["node", "--test", "web/app.test.js", "web/app-state.test.js"],
        cwd=root,
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ('{"value":1.0}', '{"value":1}'),
        ('{"value":1e-6}', '{"value":0.000001}'),
        ('{"value":1e-7}', '{"value":1e-7}'),
        ('{"value":-0.0}', '{"value":0}'),
        (r'{"\ue000":1,"\ud800\udc00":2}', '{"𐀀":2,"\ue000":1}'),
    ],
)
def test_python_canonical_json_matches_ecmascript_number_and_key_order(raw: str, expected: str) -> None:
    assert canonical_dumps(loads(raw)) == expected


@pytest.mark.parametrize("value", [9_007_199_254_740_991, -9_007_199_254_740_991,
    float(9_007_199_254_740_991), float(-9_007_199_254_740_991)])
def test_safe_integer_endpoints_are_valid(value: int | float) -> None:
    assert canonical_dumps(value) == str(int(value))


@pytest.mark.parametrize("value", [[float("nan")], {"\udfff": "invalid key"},
    {"é": 1, "e\u0301": 2}, {"a": 1, " a ": 2}, [9_007_199_254_740_992]])
@pytest.mark.parametrize("operation", [validate_value, canonical_dumps, pretty_dumps])
def test_programmatic_values_obey_the_same_strict_domain_as_parsed_json(value: object, operation) -> None:
    with pytest.raises(StrictJSONError):
        operation(value)


@pytest.mark.parametrize(("value", "expected"), [(-1.25, "-1.25"), (0.125, "0.125"),
    (0.01, "0.01"), (-1.25e-7, "-1.25e-7"), (1.2e-7, "1.2e-7"), (1200.0, "1200")])
def test_canonical_fractional_numbers_preserve_sign_and_decimal_position(value: float, expected: str) -> None:
    assert canonical_dumps(value) == expected
