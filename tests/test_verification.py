from __future__ import annotations

import pytest

from glass_clerk.ae_intake import derive_intake_fields_from_ae_verification
from glass_clerk.verification import build_verification_result, validate_verification_result


def _result() -> dict:
    return {"spec": "VerificationResult_v1", "validator_spec": "attestation_engine.evidence_validator.v1",
            "verified": True, "gate": "allow", "execution_id": "run-1",
            "evidence_root_sha256": "b" * 64, "bundle_sha256": "a" * 64,
            "payment_leaf_sha256": ["c" * 64],
            "checks": [{"id": "bound", "ok": True, "detail": "matched"}], "errors": []}


@pytest.mark.parametrize("patch", [
    {"execution_id": ""}, {"execution_id": False}, {"verified": 1}, {"gate": "deny"},
    {"spec": "v2"}, {"validator_spec": "other"}, {"extra": True},
    {"bundle_sha256": "A" * 64}, {"evidence_root_sha256": "g" * 64},
    {"bundle_sha256": "a" * 63}, {"bundle_sha256": 42},
    {"payment_leaf_sha256": "c" * 64}, {"payment_leaf_sha256": [None]},
    {"payment_leaf_sha256": ["invalid"]}, {"checks": None}, {"checks": [True]},
    {"checks": [{"id": "bound", "ok": 1, "detail": "matched"}]},
    {"checks": [{"id": 42, "ok": True, "detail": "matched"}]},
    {"checks": [{"id": "bound", "ok": True, "detail": None}]},
    {"checks": [{"id": "bound", "ok": False, "detail": "mismatch"}]},
    {"errors": None}, {"errors": ["failed"]},
    {"errors": [{"code": "failed", "path": "/", "message": "failure"}]},
])
def test_verification_rejects_malformed_or_contradictory_evidence(patch: dict) -> None:
    with pytest.raises(ValueError):
        validate_verification_result(_result() | patch)


def test_verification_preserves_valid_evidence_and_accepts_consistent_denial() -> None:
    result = _result()
    assert validate_verification_result(result) == result
    result.update(verified=False, gate="deny", execution_id=None, bundle_sha256=None,
                  errors=[{"code": "failed", "path": "/", "message": "failure"}])
    assert validate_verification_result(result) == result
    result["errors"][0]["path"] = None
    with pytest.raises(ValueError):
        validate_verification_result(result)


def test_verification_builder_preserves_checks_errors_and_leaf_hashes() -> None:
    expected = _result()
    built = build_verification_result(**{key: expected[key] for key in (
        "verified", "checks", "errors", "execution_id", "bundle_sha256",
        "evidence_root_sha256", "payment_leaf_sha256",
    )})
    assert built == expected


@pytest.mark.parametrize("wrapper", [{}, {"ok": True, "success": True}, {"ok": "true"},
    {"ok": 1}, {"ok": False}, {"success": False}])
def test_intake_rejects_ambiguous_nonboolean_or_contradictory_wrapper(wrapper: dict) -> None:
    with pytest.raises(ValueError):
        derive_intake_fields_from_ae_verification({"result": _result(), **wrapper})


def test_intake_accepts_both_wrapper_names_and_falls_back_to_evidence_hash() -> None:
    result = _result()
    result["bundle_sha256"] = None
    for envelope in (result, {"result": result, "ok": True}, {"result": result, "success": True}):
        fields = derive_intake_fields_from_ae_verification(envelope)
        assert fields["source_sha256"] == "b" * 64
        assert fields["ae_all_steps_verified"] == "true"
    result["evidence_root_sha256"] = None
    with pytest.raises(ValueError):
        derive_intake_fields_from_ae_verification(result)
