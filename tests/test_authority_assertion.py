from __future__ import annotations

import pytest

from glass_clerk.ae_intake import (
    FAIL_AUTHORITY_ASSERTION,
    evaluate_authority_assertion_postflight,
)


SUBJECT_HASH = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
CHECKED_AT = "2026-06-10T08:30:00Z"


def _authority_policy() -> dict:
    return {
        "spec": "authority_assertion_policy.v1",
        "authorities": {
            "brand_director_v1": {
                "scopes": ["campaign_asset_handoff"],
                "purposes": ["postflight_acceptance"],
                "assertions": ["approved_for_campaign_use"],
                "revoked_assertion_ids": ["auth_revoked"],
            }
        },
    }


def _authority_assertion() -> dict:
    return {
        "spec": "authority_assertion.v1",
        "assertion_id": "auth_001",
        "authority_id": "brand_director_v1",
        "subject_hash": SUBJECT_HASH,
        "scope": "campaign_asset_handoff",
        "purpose": "postflight_acceptance",
        "assertion": "approved_for_campaign_use",
        "issued_at": "2026-06-10T08:00:00Z",
        "expires_at": "2026-09-01T00:00:00Z",
        "revocation_id": None,
    }


def _decision(
    *,
    assertion: dict | None = None,
    policy: dict | None = None,
    subject_hash: str = SUBJECT_HASH,
    checked_at_utc: str = CHECKED_AT,
    ae_verified: bool = True,
) -> dict:
    return evaluate_authority_assertion_postflight(
        authority_assertion=_authority_assertion() if assertion is None else assertion,
        authority_policy=_authority_policy() if policy is None else policy,
        subject_hash=subject_hash,
        checked_at_utc=checked_at_utc,
        ae_verified=ae_verified,
    )


def test_authority_assertion_allows_exact_scoped_postflight_acceptance() -> None:
    result = _decision()

    assert result["decision"] == "allow"
    assert result["reason_code"] == "PASS"
    assert result["reasons"] == []
    assert result["authority_id"] == "brand_director_v1"
    assert result["expected_subject_hash"] == SUBJECT_HASH
    assert result["observed_subject_hash"] == SUBJECT_HASH


@pytest.mark.parametrize(
    ("patch", "expected_reason"),
    [
        ({"subject_hash": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, "subject_hash_mismatch"),
        ({"authority_id": "legal_v1"}, "unknown_authority:legal_v1"),
        ({"scope": "invoice_payment_release"}, "scope_not_allowed:invoice_payment_release"),
        ({"purpose": "preflight_instruction"}, "purpose_not_allowed:preflight_instruction"),
        ({"assertion": "looks_ok_to_me"}, "assertion_not_allowed:looks_ok_to_me"),
        ({"issued_at": "2026-06-11T08:00:00Z"}, "assertion_not_yet_valid"),
        ({"expires_at": "2026-06-10T08:30:00Z"}, "assertion_expired"),
        ({"assertion_id": "auth_revoked"}, "assertion_revoked:auth_revoked"),
        ({"revocation_id": "rev_001"}, "revocation_id_present:rev_001"),
        ({"spec": "authority_assertion.v2"}, "invalid_spec:authority_assertion.v2"),
    ],
)
def test_authority_assertion_denies_when_binding_or_policy_fails(patch: dict, expected_reason: str) -> None:
    assertion = _authority_assertion()
    assertion.update(patch)

    result = _decision(assertion=assertion)

    assert result["decision"] == "deny"
    assert result["reason_code"] == FAIL_AUTHORITY_ASSERTION
    assert expected_reason in result["reasons"]


def test_authority_assertion_denies_when_ae_verification_failed() -> None:
    result = _decision(ae_verified=False)

    assert result["decision"] == "deny"
    assert result["reason_code"] == FAIL_AUTHORITY_ASSERTION
    assert result["reasons"] == ["ae_not_verified"]


def test_authority_assertion_denies_string_false_ae_verification() -> None:
    result = _decision(ae_verified="false")  # type: ignore[arg-type]

    assert result["decision"] == "deny"
    assert result["reason_code"] == FAIL_AUTHORITY_ASSERTION
    assert result["reasons"] == ["invalid_ae_verified_type"]


def test_authority_assertion_denies_missing_assertion() -> None:
    result = evaluate_authority_assertion_postflight(
        authority_assertion=None,
        authority_policy=_authority_policy(),
        subject_hash=SUBJECT_HASH,
        checked_at_utc=CHECKED_AT,
        ae_verified=True,
    )

    assert result["decision"] == "deny"
    assert result["reason_code"] == FAIL_AUTHORITY_ASSERTION
    assert result["reasons"] == ["missing_authority_assertion"]


def test_authority_assertion_denies_unknown_fields() -> None:
    assertion = _authority_assertion()
    assertion["alpha"] = "approved because it feels right"

    result = _decision(assertion=assertion)

    assert result["decision"] == "deny"
    assert result["reasons"] == ["unknown_field:alpha"]


def test_authority_assertion_denies_missing_revocation_state() -> None:
    assertion = _authority_assertion()
    del assertion["revocation_id"]

    result = _decision(assertion=assertion)

    assert result["decision"] == "deny"
    assert result["reasons"] == ["missing_field:revocation_id"]


@pytest.mark.parametrize("value", ["", None, False, 0, [], {}])
def test_authority_assertion_requires_a_nonempty_string_id(value: object) -> None:
    assertion = _authority_assertion()
    assertion["assertion_id"] = value

    result = _decision(assertion=assertion)

    assert result["decision"] == "deny"
    assert result["reason_code"] == FAIL_AUTHORITY_ASSERTION
    assert result["reasons"] == ["invalid_field:assertion_id"]


def test_authority_assertion_requires_an_id() -> None:
    assertion = _authority_assertion()
    del assertion["assertion_id"]
    result = _decision(assertion=assertion)
    assert result["decision"] == "deny"
    assert result["reasons"] == ["missing_field:assertion_id"]


@pytest.mark.parametrize("field", ["issued_at", "expires_at", "checked_at_utc"])
@pytest.mark.parametrize("value", ["not-a-date", "2026-06-10T08:30:00"])
def test_authority_assertion_rejects_invalid_or_timezone_free_dates(field: str, value: str) -> None:
    assertion = _authority_assertion()
    kwargs = {}
    if field == "checked_at_utc":
        kwargs[field] = value
    else:
        assertion[field] = value
    result = _decision(assertion=assertion, **kwargs)
    assert result["decision"] == "deny"
    assert f"invalid_datetime:{field}" in result["reasons"]


def test_authority_assertion_accepts_exact_issue_time_with_equivalent_timezone() -> None:
    assertion = _authority_assertion()
    assertion["issued_at"] = "2026-06-10T10:30:00+02:00"
    result = _decision(assertion=assertion)
    assert result["decision"] == "allow"
    assert result["reasons"] == []
    # These fields bind the decision to the assertion the caller evaluated.
    for field in ("assertion_id", "scope", "purpose", "assertion"):
        assert result[field] == assertion[field]
    assert result["checked_at_utc"] == CHECKED_AT


@pytest.mark.parametrize("field", ["scopes", "purposes", "assertions", "revoked_assertion_ids"])
@pytest.mark.parametrize("value", ["all", [""], [False]])
def test_authority_assertion_rejects_malformed_policy_lists(field: str, value: object) -> None:
    policy = _authority_policy()
    policy["authorities"]["brand_director_v1"][field] = value
    result = _decision(policy=policy)
    assert result["decision"] == "deny"
    assert f"policy_invalid_allowlist:{field}" in result["reasons"]


@pytest.mark.parametrize("field", ["scopes", "purposes", "assertions"])
def test_authority_assertion_requires_policy_allowlists(field: str) -> None:
    policy = _authority_policy()
    del policy["authorities"]["brand_director_v1"][field]
    result = _decision(policy=policy)
    assert result["decision"] == "deny"
    assert f"policy_missing_allowlist:{field}" in result["reasons"]


def test_authority_assertion_allows_policy_without_optional_revocation_list() -> None:
    policy = _authority_policy()
    del policy["authorities"]["brand_director_v1"]["revoked_assertion_ids"]
    assert _decision(policy=policy)["decision"] == "allow"


@pytest.mark.parametrize('field', ['spec', 'assertion_id', 'authority_id', 'subject_hash', 'scope',
                                  'purpose', 'assertion', 'issued_at', 'expires_at'])
@pytest.mark.parametrize('missing', [True, False])
def test_invalid_authority_fields_preserve_other_bindings_and_report_all_missing_fields(field, missing):
    assertion = _authority_assertion()
    if missing:
        del assertion[field]
    else:
        assertion[field] = ''
    result = _decision(assertion=assertion)
    assert result['decision'] == 'deny'
    assert ('missing_field:' if missing else 'invalid_field:') + field in result['reasons']
    for name in ['assertion_id', 'authority_id', 'scope', 'purpose', 'assertion']:
        assert result[name] == ('' if name == field else assertion[name])
    assert result['observed_subject_hash'] == ('' if field == 'subject_hash' else SUBJECT_HASH)
    assert result['checked_at_utc'] == CHECKED_AT
    assert result['expected_subject_hash'] == SUBJECT_HASH


@pytest.mark.parametrize('checked_at', ['', None, False, 42])
def test_invalid_evaluation_time_fails_closed_with_a_typed_reason(checked_at):
    result = _decision(checked_at_utc=checked_at)
    assert result['decision'] == 'deny'
    assert result['reasons'] == ['invalid_datetime:checked_at_utc']


@pytest.mark.parametrize(('policy', 'reason'), [
    ({'spec': 'wrong', 'authorities': {}}, 'policy_invalid_spec:wrong'),
    ({'spec': 'authority_assertion_policy.v1'}, 'policy_missing_authorities'),
])
def test_authority_policy_failure_has_actionable_reason(policy, reason):
    result = _decision(policy=policy)
    assert result['decision'] == 'deny'
    assert reason in result['reasons']


def test_missing_assertion_decision_retains_evaluation_context():
    result = evaluate_authority_assertion_postflight(authority_assertion=None, authority_policy=_authority_policy(),
        subject_hash=SUBJECT_HASH, checked_at_utc=CHECKED_AT, ae_verified=True)
    assert result['checked_at_utc'] == CHECKED_AT
    assert result['expected_subject_hash'] == SUBJECT_HASH
    assert result['observed_subject_hash'] == ''
