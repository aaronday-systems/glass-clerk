from __future__ import annotations

from typing import Any, Mapping, Sequence


VERIFICATION_RESULT_SPEC = "VerificationResult_v1"
VERIFICATION_VALIDATOR_SPEC = "attestation_engine.evidence_validator.v1"
VERIFICATION_RESULT_FIELDS = frozenset(
    {
        "spec",
        "validator_spec",
        "verified",
        "gate",
        "execution_id",
        "evidence_root_sha256",
        "bundle_sha256",
        "payment_leaf_sha256",
        "checks",
        "errors",
    }
)


def _sha256_or_none(value: Any, *, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
        raise ValueError(f"{field} must be null or a lowercase 64-char sha256")
    return value


def validate_verification_result(result: Mapping[str, Any]) -> dict[str, Any]:
    if set(result) != VERIFICATION_RESULT_FIELDS:
        missing = sorted(VERIFICATION_RESULT_FIELDS - set(result))
        extra = sorted(set(result) - VERIFICATION_RESULT_FIELDS)
        raise ValueError(f"VerificationResult_v1 fields mismatch; missing={missing} extra={extra}")
    if result.get("spec") != VERIFICATION_RESULT_SPEC:
        raise ValueError("verification spec must be VerificationResult_v1")
    if result.get("validator_spec") != VERIFICATION_VALIDATOR_SPEC:
        raise ValueError("verification validator_spec is unsupported")
    verified = result.get("verified")
    if type(verified) is not bool:
        raise ValueError("verification verified must be a boolean")
    if result.get("gate") != ("allow" if verified else "deny"):
        raise ValueError("verification gate contradicts verified")
    execution_id = result.get("execution_id")
    if execution_id is not None and (not isinstance(execution_id, str) or not execution_id):
        raise ValueError("verification execution_id must be null or a non-empty string")
    _sha256_or_none(result.get("evidence_root_sha256"), field="evidence_root_sha256")
    _sha256_or_none(result.get("bundle_sha256"), field="bundle_sha256")

    leaves = result.get("payment_leaf_sha256")
    if not isinstance(leaves, list):
        raise ValueError("payment_leaf_sha256 must be an array")
    for index, leaf in enumerate(leaves):
        if _sha256_or_none(leaf, field=f"payment_leaf_sha256[{index}]") is None:
            raise ValueError(f"payment_leaf_sha256[{index}] must not be null")

    checks = result.get("checks")
    if not isinstance(checks, list):
        raise ValueError("verification checks must be an array")
    for index, check in enumerate(checks):
        if not isinstance(check, Mapping) or set(check) != {"id", "ok", "detail"}:
            raise ValueError(f"checks[{index}] fields mismatch")
        if not isinstance(check["id"], str) or type(check["ok"]) is not bool or not isinstance(check["detail"], str):
            raise ValueError(f"checks[{index}] types mismatch")

    errors = result.get("errors")
    if not isinstance(errors, list):
        raise ValueError("verification errors must be an array")
    for index, error in enumerate(errors):
        if not isinstance(error, Mapping) or set(error) != {"code", "path", "message"}:
            raise ValueError(f"errors[{index}] fields mismatch")
        if any(not isinstance(error[field], str) for field in ("code", "path", "message")):
            raise ValueError(f"errors[{index}] types mismatch")

    if verified is not (all(check["ok"] for check in checks) and not errors):
        raise ValueError("verification verified contradicts checks or errors")
    return dict(result)


def build_verification_result(
    *,
    verified: bool,
    checks: Sequence[Mapping[str, Any]],
    errors: Sequence[Mapping[str, Any]],
    execution_id: str | None = None,
    evidence_root_sha256: str | None = None,
    bundle_sha256: str | None = None,
    payment_leaf_sha256: Sequence[str] = (),
) -> dict[str, Any]:
    if type(verified) is not bool:
        raise ValueError("verified must be a boolean")
    normalized_checks: list[dict[str, Any]] = []
    for index, check in enumerate(checks):
        check_id = check.get("id")
        ok = check.get("ok")
        detail = check.get("detail")
        if not isinstance(check_id, str) or not check_id:
            raise ValueError(f"checks[{index}].id must be a non-empty string")
        if type(ok) is not bool:
            raise ValueError(f"checks[{index}].ok must be a boolean")
        if not isinstance(detail, str):
            raise ValueError(f"checks[{index}].detail must be a string")
        normalized_checks.append({"id": check_id, "ok": ok, "detail": detail})

    normalized_errors: list[dict[str, str]] = []
    for index, error in enumerate(errors):
        code = error.get("code")
        path = error.get("path")
        message = error.get("message")
        if not all(isinstance(item, str) for item in (code, path, message)):
            raise ValueError(f"errors[{index}] must contain string code, path, and message")
        normalized_errors.append({"code": code, "path": path, "message": message})

    leaves = list(payment_leaf_sha256)
    if any(not isinstance(item, str) for item in leaves):
        raise ValueError("payment_leaf_sha256 must be an array of strings")
    result = {
        "spec": VERIFICATION_RESULT_SPEC,
        "validator_spec": VERIFICATION_VALIDATOR_SPEC,
        "verified": verified,
        "gate": "allow" if verified else "deny",
        "execution_id": execution_id,
        "evidence_root_sha256": evidence_root_sha256,
        "bundle_sha256": bundle_sha256,
        "payment_leaf_sha256": leaves,
        "checks": normalized_checks,
        "errors": normalized_errors,
    }
    return validate_verification_result(result)
