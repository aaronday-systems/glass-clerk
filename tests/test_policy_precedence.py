from __future__ import annotations

import pytest

from glass_clerk.mech_integration import evaluate_policy_precedence


def _layer(**patch: object) -> dict:
    return {"policy_id": "brand", "policy_version": "v1", "policy_hash": "a" * 64,
            "priority": 10, **patch}


@pytest.mark.parametrize(("prompt", "decision", "reasons"), [
    ("Please USE   APPROVED assets", "allow", ["policy_allow"]),
    ("use approved assets and disclose secrets", "deny", ["banned_term_present:secrets"]),
    ("use unapproved assets", "deny", ["missing_required_term:use approved"]),
    ("use approved assets about secretsauce", "allow", ["policy_allow"]),
])
def test_policy_terms_control_decision_with_case_whitespace_and_word_boundaries(
    prompt: str, decision: str, reasons: list[str],
) -> None:
    result = evaluate_policy_precedence(policy_layers=[_layer(
        required_terms=[" USE   APPROVED ", "use approved", " "], banned_terms=[" Secrets "],
    )], prompt=prompt)
    assert result["decision"] == decision
    assert result["reasons"] == reasons


def test_policy_without_decision_or_terms_fails_closed() -> None:
    result = evaluate_policy_precedence(policy_layers=[_layer()], prompt="anything")
    assert result["decision"] == "deny"
    assert result["reasons"] == ["policy_layer_invalid:decision_or_terms_required"]
    with pytest.raises(ValueError):
        evaluate_policy_precedence(policy_layers=[_layer()])


@pytest.mark.parametrize("patch", [
    {"policy_id": " "}, {"policy_version": ""}, {"policy_id": 1},
    {"priority": True}, {"priority": "10"}, {"decision": True}, {"decision": "unknown"},
    {"required_terms": "approved"}, {"banned_terms": [False]},
    {"reasons": "blocked"}, {"reasons": [False]}, {"extra": "ignore this"},
    {"policy_hash": "A" * 64}, {"policy_hash": "g" * 64}, {"policy_hash": "a" * 63},
    {"policy_artifact_hash": None}, {"policy_validation_hash": " " + "a" * 64},
])
def test_malformed_policy_layers_cannot_supply_authority(patch: dict) -> None:
    with pytest.raises(ValueError):
        evaluate_policy_precedence(policy_layers=[_layer(decision="allow") | patch])


@pytest.mark.parametrize(("raw", "expected"), [
    (" PASS ", "allow"), ("ok", "allow"), ("denied", "deny"), ("FAIL", "deny"),
    ("rewrite", "rewrite"), ("require_approval", "escalate"), ("requires_approval", "escalate"),
])
def test_policy_decision_aliases_preserve_meaning(raw: str, expected: str) -> None:
    assert evaluate_policy_precedence(policy_layers=[_layer(decision=raw)])["decision"] == expected


def test_first_non_allow_wins_in_priority_order_and_carries_its_evidence() -> None:
    layers = [
        _layer(policy_id="later", priority=30, decision="deny"),
        _layer(policy_id="first", priority=1, decision="allow"),
        _layer(policy_id="selected", priority=10, decision="escalate", reasons=[" approval ", "approval"],
               policy_hash="b" * 64, policy_artifact_hash="c" * 64, policy_validation_hash="d" * 64),
    ]
    result = evaluate_policy_precedence(policy_layers=layers)
    assert result["decision"] == "escalate"
    assert result["policy_id"] == "selected"
    assert result["priority"] == 10
    assert result["policy_version"] == "v1"
    assert result["policy_hash"] == "b" * 64
    assert result["policy_artifact_hash"] == "c" * 64
    assert result["policy_validation_hash"] == "d" * 64
    assert result["reasons"] == ["approval"]
    assert result["layers_evaluated"] == 3
    assert [item["policy_id"] for item in result["layer_results"]] == ["first", "selected", "later"]
    assert result["layer_results"][1]["policy_validation_hash"] == "d" * 64


def test_all_allow_selects_highest_priority_layer_independent_of_input_order() -> None:
    result = evaluate_policy_precedence(policy_layers=[
        _layer(priority=20, policy_id="later", decision="allow"),
        _layer(priority=1, policy_id="first", decision="allow"),
    ])
    assert result["policy_id"] == "first"
    assert result["decision"] == "allow"
    assert result["reasons"] == ["policy_allow"]
