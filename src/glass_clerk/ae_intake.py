from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from .verification import validate_verification_result


AUTHORITY_ASSERTION_SPEC = "authority_assertion.v1"
AUTHORITY_ASSERTION_POLICY_SPEC = "authority_assertion_policy.v1"
FAIL_AUTHORITY_ASSERTION = "FAIL_AUTHORITY_ASSERTION"

_AUTHORITY_STRING_FIELDS = (
    "spec",
    "assertion_id",
    "authority_id",
    "subject_hash",
    "scope",
    "purpose",
    "assertion",
    "issued_at",
    "expires_at",
)
_AUTHORITY_FIELDS = set(_AUTHORITY_STRING_FIELDS) | {"revocation_id"}


def derive_intake_fields_from_ae_verification(ae_verification: Mapping[str, Any]) -> dict[str, str]:
    """Derive the intake routing gate payload from an AE verification envelope."""
    if "result" in ae_verification:
        success_fields = [field for field in ("ok", "success") if field in ae_verification]
        if len(success_fields) != 1:
            raise ValueError("AE verification wrapper must contain exactly one of ok or success")
        wrapper_success = ae_verification.get(success_fields[0])
        if type(wrapper_success) is not bool:
            raise ValueError(f"AE verification wrapper.{success_fields[0]} must be a boolean")
        result_raw = ae_verification.get("result")
    else:
        wrapper_success = None
        result_raw = ae_verification
    if not isinstance(result_raw, Mapping):
        raise ValueError("AE verification result must be an object")
    result = validate_verification_result(result_raw)
    verified = result["verified"]
    if wrapper_success is not None and wrapper_success is not verified:
        raise ValueError("AE verification wrapper.success contradicts result.verified")

    source_hash_raw = result.get("bundle_sha256") or result.get("evidence_root_sha256")
    if not isinstance(source_hash_raw, str) or len(source_hash_raw) != 64 or any(
        char not in "0123456789abcdef" for char in source_hash_raw
    ):
        raise ValueError("AE verification does not include bundle_sha256 or evidence_root_sha256")
    source_hash = source_hash_raw

    return {
        "ae_all_steps_verified": "true" if verified else "false",
        "ae_min_proof_tier": "bundle_integrity",
        "requested_route_action": "emit_governed_artifacts",
        "route_intent": "artifact_handoff",
        "run_report_schema": "intake.run.report.v1",
        "source_sha256": source_hash,
    }


def evaluate_authority_assertion_postflight(
    *,
    authority_assertion: Mapping[str, Any] | None,
    authority_policy: Mapping[str, Any],
    subject_hash: str,
    checked_at_utc: str,
    ae_verified: bool,
) -> dict[str, Any]:
    """Evaluate a scoped authority assertion after AE has bound the subject evidence."""
    reasons: list[str] = []
    values: dict[str, str] = {}
    observed_subject_hash = ""

    if type(ae_verified) is not bool:
        reasons.append("invalid_ae_verified_type")
    elif ae_verified is not True:
        reasons.append("ae_not_verified")

    checked_at = _parse_datetime(checked_at_utc, "checked_at_utc", reasons)

    if not isinstance(authority_assertion, Mapping):
        reasons.append("missing_authority_assertion")
        return _authority_decision(
            reasons=reasons,
            checked_at_utc=checked_at_utc,
            expected_subject_hash=subject_hash,
            observed_subject_hash=observed_subject_hash,
            values=values,
        )

    for field in sorted(str(key) for key in authority_assertion.keys()):
        if field not in _AUTHORITY_FIELDS:
            reasons.append(f"unknown_field:{field}")

    for field in _AUTHORITY_STRING_FIELDS:
        if field not in authority_assertion:
            reasons.append(f"missing_field:{field}")
            continue
        raw = authority_assertion[field]
        if not isinstance(raw, str) or raw == "":
            reasons.append(f"invalid_field:{field}")
            continue
        values[field] = raw

    if "revocation_id" not in authority_assertion:
        reasons.append("missing_field:revocation_id")
    elif authority_assertion["revocation_id"] is not None:
        reasons.append(f"revocation_id_present:{authority_assertion['revocation_id']}")

    observed_subject_hash = values.get("subject_hash", "")
    if values.get("spec") and values["spec"] != AUTHORITY_ASSERTION_SPEC:
        reasons.append(f"invalid_spec:{values['spec']}")

    if observed_subject_hash and observed_subject_hash != subject_hash:
        reasons.append("subject_hash_mismatch")

    issued_at = None
    if values.get("issued_at"):
        issued_at = _parse_datetime(values["issued_at"], "issued_at", reasons)
    expires_at = None
    if values.get("expires_at"):
        expires_at = _parse_datetime(values["expires_at"], "expires_at", reasons)

    if checked_at is not None and issued_at is not None and issued_at > checked_at:
        reasons.append("assertion_not_yet_valid")
    if checked_at is not None and expires_at is not None and expires_at <= checked_at:
        reasons.append("assertion_expired")

    authority = _policy_authority(authority_policy, values.get("authority_id", ""), reasons)
    if authority is not None:
        _check_allowed_value(authority, "scopes", values.get("scope", ""), "scope_not_allowed", reasons)
        _check_allowed_value(authority, "purposes", values.get("purpose", ""), "purpose_not_allowed", reasons)
        _check_allowed_value(authority, "assertions", values.get("assertion", ""), "assertion_not_allowed", reasons)
        revoked_assertions = _policy_string_set(authority, "revoked_assertion_ids", reasons, required=False)
        assertion_id = values.get("assertion_id", "")
        if assertion_id and assertion_id in revoked_assertions:
            reasons.append(f"assertion_revoked:{assertion_id}")

    return _authority_decision(
        reasons=reasons,
        checked_at_utc=checked_at_utc,
        expected_subject_hash=subject_hash,
        observed_subject_hash=observed_subject_hash,
        values=values,
    )


def _authority_decision(
    *,
    reasons: list[str],
    checked_at_utc: str,
    expected_subject_hash: str,
    observed_subject_hash: str,
    values: Mapping[str, str],
) -> dict[str, Any]:
    decision = "deny" if reasons else "allow"
    return {
        "spec": "glass_clerk.authority_assertion_decision.v1",
        "decision": decision,
        "reason_code": FAIL_AUTHORITY_ASSERTION if reasons else "PASS",
        "reasons": reasons,
        "assertion_id": values.get("assertion_id", ""),
        "authority_id": values.get("authority_id", ""),
        "scope": values.get("scope", ""),
        "purpose": values.get("purpose", ""),
        "assertion": values.get("assertion", ""),
        "checked_at_utc": checked_at_utc,
        "expected_subject_hash": expected_subject_hash,
        "observed_subject_hash": observed_subject_hash,
    }


def _parse_datetime(value: str, field: str, reasons: list[str]) -> datetime | None:
    if not isinstance(value, str) or not value:
        reasons.append(f"invalid_datetime:{field}")
        return None
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        reasons.append(f"invalid_datetime:{field}")
        return None
    if parsed.tzinfo is None:
        reasons.append(f"invalid_datetime:{field}")
        return None
    return parsed.astimezone(timezone.utc)


def _policy_authority(
    authority_policy: Mapping[str, Any],
    authority_id: str,
    reasons: list[str],
) -> Mapping[str, Any] | None:
    spec = authority_policy.get("spec")
    if spec != AUTHORITY_ASSERTION_POLICY_SPEC:
        reasons.append(f"policy_invalid_spec:{spec}")

    authorities = authority_policy.get("authorities")
    if not isinstance(authorities, Mapping):
        reasons.append("policy_missing_authorities")
        return None
    if not authority_id:
        return None

    authority = authorities.get(authority_id)
    if not isinstance(authority, Mapping):
        reasons.append(f"unknown_authority:{authority_id}")
        return None
    return authority


def _check_allowed_value(
    authority: Mapping[str, Any],
    policy_field: str,
    observed: str,
    reason_prefix: str,
    reasons: list[str],
) -> None:
    allowed = _policy_string_set(authority, policy_field, reasons, required=True)
    if observed and observed not in allowed:
        reasons.append(f"{reason_prefix}:{observed}")


def _policy_string_set(
    authority: Mapping[str, Any],
    policy_field: str,
    reasons: list[str],
    *,
    required: bool,
) -> set[str]:
    raw = authority.get(policy_field)
    if raw is None:
        if required:
            reasons.append(f"policy_missing_allowlist:{policy_field}")
        return set()
    if not isinstance(raw, list) or not all(isinstance(item, str) and item for item in raw):
        reasons.append(f"policy_invalid_allowlist:{policy_field}")
        return set()
    return set(raw)
