from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

from .control_proof import default_control_cases_path, run_control_proof
from .mech_integration import (
    ACTION_ENVIRONMENT_KEYS,
    MECH_ACTION_WRAPPER_SPEC,
    MECH_DECISION_RECEIPT_SPEC,
    build_command_policy,
    build_decision_receipt_v2,
    build_verification_result_bridge,
    evaluate_pre_action,
    load_task_envelope,
)
from .policy_packs import default_packs_dir, load_pack, policy_artifact_payload
from .strict_json import canonical_dumps, clone, load_object, sha256_hex


MECH_SPEC = "glass_clerk_mech_gate_v2"
MECH_BOUND_BUNDLE_SPEC = "glass_clerk_mech_bound_bundle_v2"
MECH_GATE_SCOPE = "side_effect_authority"

EXIT_PASS = 0
EXIT_FAIL_FALSE_ALLOW = 2
EXIT_FAIL_CONTROL_STATUS = 3
EXIT_FAIL_ARTIFACT_MISSING = 4
EXIT_FAIL_ARTIFACT_INVALID = 5
EXIT_FAIL_BINDING = 6
EXIT_FAIL_EXECUTION = 7

REASON_PASS = "PASS"
REASON_FAIL_FALSE_ALLOW = "FAIL_FALSE_ALLOW"
REASON_FAIL_CONTROL_STATUS = "FAIL_CONTROL_STATUS"
REASON_FAIL_ARTIFACT_MISSING = "FAIL_ARTIFACT_MISSING"
REASON_FAIL_ARTIFACT_INVALID = "FAIL_ARTIFACT_INVALID"
REASON_FAIL_BINDING = "FAIL_BINDING"
REASON_FAIL_EXECUTION = "FAIL_EXECUTION"
MECH_GATE_SUMMARY_FIELDS = frozenset(
    {
        "artifact_verified",
        "authorization_decision",
        "bundle_path",
        "gate_decision",
        "gate_scope",
        "mech_spec",
        "observed_bundle_sha256",
        "observed_control_status",
        "observed_false_allow",
        "observed_pack_id",
        "observed_verified",
        "reason_code",
        "side_effect_authorized",
    }
)
_GATE_REASON_CODES = frozenset(
    {
        REASON_PASS,
        REASON_FAIL_FALSE_ALLOW,
        REASON_FAIL_CONTROL_STATUS,
        REASON_FAIL_ARTIFACT_MISSING,
        REASON_FAIL_ARTIFACT_INVALID,
        REASON_FAIL_BINDING,
        REASON_FAIL_EXECUTION,
    }
)


def _stable_json(value: dict[str, Any]) -> str:
    return canonical_dumps(value)


def _payload_sha256(payload: Any) -> str:
    return sha256_hex(payload)


def _clone_json(value: Any) -> Any:
    return clone(value)


def _summary_for(
    *,
    gate_decision: str,
    reason_code: str,
    artifact_verified: bool | None,
    authorization_decision: str | None,
    observed_false_allow: int | None,
    observed_control_status: str | None,
    observed_pack_id: str | None,
    observed_verified: bool | None,
    bundle_path: Path,
    observed_bundle_sha256: str | None,
    action_requested: bool | None = None,
) -> dict[str, Any]:
    side_effect_authorized = (
        gate_decision == REASON_PASS
        and artifact_verified is True
        and authorization_decision == "allow"
        and action_requested is True
    )
    return {
        "bundle_path": str(bundle_path),
        "artifact_verified": artifact_verified,
        "authorization_decision": authorization_decision,
        "gate_scope": MECH_GATE_SCOPE,
        "gate_decision": gate_decision,
        "mech_spec": MECH_SPEC,
        "observed_bundle_sha256": observed_bundle_sha256,
        "observed_control_status": observed_control_status,
        "observed_false_allow": observed_false_allow,
        "observed_pack_id": observed_pack_id,
        "observed_verified": observed_verified,
        "reason_code": reason_code,
        "side_effect_authorized": side_effect_authorized,
    }


def validate_mech_gate_summary(payload: Mapping[str, Any]) -> dict[str, Any]:
    if set(payload) != MECH_GATE_SUMMARY_FIELDS:
        raise ValueError("mech-gate summary fields mismatch")
    if payload.get("mech_spec") != MECH_SPEC or payload.get("gate_scope") != MECH_GATE_SCOPE:
        raise ValueError("mech-gate summary identity mismatch")
    if not isinstance(payload.get("bundle_path"), str) or not payload["bundle_path"]:
        raise ValueError("mech-gate bundle_path must be a non-empty string")
    gate_decision = payload.get("gate_decision")
    reason_code = payload.get("reason_code")
    if gate_decision not in {"PASS", "FAIL"} or reason_code not in _GATE_REASON_CODES:
        raise ValueError("mech-gate decision or reason code is invalid")
    if (gate_decision == "PASS") != (reason_code == REASON_PASS):
        raise ValueError("mech-gate decision contradicts reason code")

    artifact_verified = payload.get("artifact_verified")
    if artifact_verified is not None and type(artifact_verified) is not bool:
        raise ValueError("mech-gate artifact_verified must be boolean or null")
    authorization_decision = payload.get("authorization_decision")
    if authorization_decision is not None and authorization_decision not in {"allow", "deny", "escalate", "rewrite"}:
        raise ValueError("mech-gate authorization_decision is invalid")
    observed_bundle_sha256 = payload.get("observed_bundle_sha256")
    if observed_bundle_sha256 is not None:
        _validate_sha256_hex("observed_bundle_sha256", observed_bundle_sha256)
    observed_false_allow = payload.get("observed_false_allow")
    if observed_false_allow is not None and type(observed_false_allow) is not int:
        raise ValueError("mech-gate observed_false_allow must be integer or null")
    observed_control_status = payload.get("observed_control_status")
    if observed_control_status is not None and not isinstance(observed_control_status, str):
        raise ValueError("mech-gate observed_control_status must be string or null")
    observed_pack_id = payload.get("observed_pack_id")
    if observed_pack_id is not None and (not isinstance(observed_pack_id, str) or not observed_pack_id):
        raise ValueError("mech-gate observed_pack_id must be a non-empty string or null")
    observed_verified = payload.get("observed_verified")
    if observed_verified is not None and type(observed_verified) is not bool:
        raise ValueError("mech-gate observed_verified must be boolean or null")
    if type(payload.get("side_effect_authorized")) is not bool:
        raise ValueError("mech-gate side_effect_authorized must be a boolean")

    if gate_decision == "PASS" and not (
        artifact_verified is True
        and observed_false_allow == 0
        and observed_control_status == "PASS"
        and observed_verified is True
    ):
        raise ValueError("mech-gate PASS contradicts observed verification evidence")
    if payload["side_effect_authorized"] is True and not (
        gate_decision == "PASS"
        and artifact_verified is True
        and authorization_decision == "allow"
    ):
        raise ValueError("mech-gate side-effect authority contradicts gate evidence")
    if gate_decision == "FAIL" and payload["side_effect_authorized"] is not False:
        raise ValueError("failed mech-gate summary cannot authorize side effects")
    return dict(payload)


def _load_json_obj(path: Path) -> dict[str, Any]:
    return load_object(path)


def _validate_sha256_hex(name: str, value: Any) -> str:
    if not isinstance(value, str) or value != value.strip().lower():
        raise ValueError(f"{name} must be a lowercase 64-char hex sha256")
    token = value
    if len(token) != 64 or any(ch not in "0123456789abcdef" for ch in token):
        raise ValueError(f"{name} must be a lowercase 64-char hex sha256")
    return token


def _bundle_hash(bundle: Mapping[str, Any]) -> str:
    canonical = _clone_json(bundle)
    if isinstance(canonical, dict):
        canonical.pop("bundle_sha256", None)
    if not isinstance(canonical, dict):
        raise ValueError("bound bundle must be an object")
    return _payload_sha256(canonical)


def _section_payload_hash(section: Mapping[str, Any], *, name: str) -> str:
    payload = section.get("payload")
    if not isinstance(payload, Mapping):
        raise ValueError(f"{name}.payload must be an object")
    return _payload_sha256(payload)


def _section_cases_hash(section: Mapping[str, Any]) -> str:
    payload = section.get("cases_payload")
    if not isinstance(payload, Mapping):
        raise ValueError("control_proof.cases_payload must be an object")
    return _payload_sha256(payload)


def _require_mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be an object")
    return value


def _require_exact_fields(value: Any, name: str, expected: set[str]) -> Mapping[str, Any]:
    payload = _require_mapping(value, name)
    if set(payload) != expected:
        raise ValueError(f"{name} fields mismatch")
    return payload


def _validate_source_name(value: Any, *, name: str, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or not value or "/" in value or "\\" in value:
        raise ValueError(f"{name} must be a portable basename")
    return value


def _verify_payload_section(section: Mapping[str, Any], *, name: str) -> Mapping[str, Any]:
    payload = _require_mapping(section.get("payload"), f"{name}.payload")
    observed_hash = _validate_sha256_hex(f"{name}.sha256", section.get("sha256"))
    if _payload_sha256(payload) != observed_hash:
        raise ValueError(f"{name}.sha256 mismatch")
    return payload


def _canonical_control_report(report: Mapping[str, Any]) -> dict[str, Any]:
    value = _clone_json(report)
    summary = value.get("summary")
    if isinstance(summary, dict):
        summary.pop("evaluated_at_utc", None)
    return value


def evaluate_bound_bundle(
    bundle_path: Path,
    *,
    trusted_allowed_commands: Sequence[Sequence[str]] = (),
    trusted_envelope_path: Path | None = None,
    trusted_action_result_path: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    if not bundle_path.exists():
        return (
            EXIT_FAIL_ARTIFACT_MISSING,
            _summary_for(
                gate_decision="FAIL",
                reason_code=REASON_FAIL_ARTIFACT_MISSING,
                artifact_verified=None,
                authorization_decision=None,
                observed_false_allow=None,
                observed_control_status=None,
                observed_pack_id=None,
                observed_verified=None,
                bundle_path=bundle_path,
                observed_bundle_sha256=None,
                action_requested=None,
            ),
        )

    try:
        bundle = _load_json_obj(bundle_path)
    except Exception:
        return (
            EXIT_FAIL_ARTIFACT_INVALID,
            _summary_for(
                gate_decision="FAIL",
                reason_code=REASON_FAIL_ARTIFACT_INVALID,
                artifact_verified=None,
                authorization_decision=None,
                observed_false_allow=None,
                observed_control_status=None,
                observed_pack_id=None,
                observed_verified=None,
                bundle_path=bundle_path,
                observed_bundle_sha256=None,
                action_requested=None,
            ),
        )

    observed_bundle_sha256: str | None = None
    observed_false_allow: int | None = None
    observed_control_status: str | None = None
    observed_pack_id: str | None = None
    observed_verified: bool | None = None
    authorization_decision: str | None = None
    action_requested: bool | None = None
    try:
        expected_top_fields = {
            "spec",
            "bundle_sha256",
            "envelope",
            "policy",
            "control_proof",
            "pre_action",
            "action_wrapper",
            "execution",
            "receipt",
            "verification",
            "metadata",
        }
        if set(bundle) != expected_top_fields:
            raise ValueError("bound bundle fields mismatch")
        if bundle.get("spec") != MECH_BOUND_BUNDLE_SPEC:
            raise ValueError(f"bundle spec must be {MECH_BOUND_BUNDLE_SPEC}")
        observed_bundle_sha256 = _validate_sha256_hex("bundle_sha256", bundle.get("bundle_sha256"))
        if _bundle_hash(bundle) != observed_bundle_sha256:
            raise ValueError("bundle_sha256 mismatch")

        envelope_section = _require_exact_fields(
            bundle.get("envelope"),
            "bundle.envelope",
            {"form_id", "pack_id", "payload", "sha256", "source_name", "task_id"},
        )
        envelope_payload = _verify_payload_section(envelope_section, name="envelope")
        if envelope_payload.get("spec") != "glass_clerk_mech_task_envelope_v1":
            raise ValueError("envelope payload spec mismatch")
        envelope_pack_id = envelope_payload.get("pack_id")
        envelope_form_id = envelope_payload.get("form_id")
        envelope_task_id = envelope_payload.get("task_id")
        if not all(isinstance(item, str) and item for item in (envelope_pack_id, envelope_form_id, envelope_task_id)):
            raise ValueError("envelope identity fields must be non-empty strings")
        if envelope_section.get("pack_id") != envelope_pack_id:
            raise ValueError("envelope pack_id duplicate mismatch")
        if envelope_section.get("form_id") != envelope_form_id:
            raise ValueError("envelope form_id duplicate mismatch")
        if envelope_section.get("task_id") != envelope_task_id:
            raise ValueError("envelope task_id duplicate mismatch")
        _validate_source_name(envelope_section.get("source_name"), name="envelope.source_name")

        trusted_envelope: Mapping[str, Any] | None = None
        if trusted_envelope_path is not None:
            trusted_envelope = load_task_envelope(trusted_envelope_path)
            if _stable_json(dict(envelope_payload)) != _stable_json(dict(trusted_envelope)):
                raise ValueError("bundle envelope does not match the gate-owned envelope")

        pinned_pack = load_pack(envelope_pack_id, default_packs_dir())
        if pinned_pack.form_id != envelope_form_id:
            raise ValueError("envelope form_id does not match pinned policy")
        pinned_policy_payload = policy_artifact_payload(pinned_pack)
        recomputed_pre_action = evaluate_pre_action(
            task_envelope=envelope_payload,
            packs_dir=default_packs_dir(),
        )

        policy_section = _require_exact_fields(
            bundle.get("policy"),
            "bundle.policy",
            {
                "pack_id",
                "payload",
                "policy_artifact_hash",
                "policy_id",
                "policy_source",
                "policy_validation_hash",
                "policy_version",
                "sha256",
            },
        )
        policy_payload = _verify_payload_section(policy_section, name="policy")
        if _stable_json(policy_payload) != _stable_json(pinned_policy_payload):
            raise ValueError("bundle policy does not match pinned local policy")
        if policy_section.get("pack_id") != envelope_pack_id:
            raise ValueError("policy pack_id mismatch")
        if policy_section.get("policy_id") != recomputed_pre_action.get("pack_id"):
            raise ValueError("policy selected identity mismatch")
        if policy_section.get("policy_artifact_hash") != recomputed_pre_action.get("policy_artifact_hash"):
            raise ValueError("policy artifact hash mismatch")
        if policy_section.get("policy_validation_hash") != recomputed_pre_action.get("policy_validation_hash"):
            raise ValueError("policy validation hash mismatch")
        if policy_section.get("policy_version") != recomputed_pre_action.get("policy_pack_version"):
            raise ValueError("policy version mismatch")
        expected_policy_source = "policy_layers" if recomputed_pre_action.get("policy_precedence_result") else "pack"
        if policy_section.get("policy_source") != expected_policy_source:
            raise ValueError("policy source mismatch")

        pre_action_section = _require_exact_fields(
            bundle.get("pre_action"), "bundle.pre_action", {"payload", "sha256"}
        )
        supplied_pre_action = _verify_payload_section(pre_action_section, name="pre_action")
        if _stable_json(supplied_pre_action) != _stable_json(recomputed_pre_action):
            raise ValueError("pre-action result does not match gate-owned recomputation")
        authorization_decision = recomputed_pre_action.get("decision")
        if authorization_decision not in {"allow", "deny", "escalate", "rewrite"}:
            raise ValueError("recomputed authorization decision is invalid")

        pinned_cases_file = default_control_cases_path(envelope_pack_id)
        if not pinned_cases_file.exists():
            raise ValueError("pinned control cases are unavailable")
        pinned_cases = _load_json_obj(pinned_cases_file)
        recomputed_control = run_control_proof(
            cases_file=pinned_cases_file,
            packs_dir=default_packs_dir(),
            output_json=None,
            output_md=None,
            output_kpi_json=None,
        )
        control_section = _require_exact_fields(
            bundle.get("control_proof"),
            "bundle.control_proof",
            {
                "cases_payload",
                "cases_sha256",
                "cases_source_name",
                "control_status",
                "false_allow",
                "payload",
                "sha256",
                "source_mode",
                "source_name",
            },
        )
        supplied_control = _verify_payload_section(control_section, name="control_proof")
        supplied_cases = _require_mapping(control_section.get("cases_payload"), "control_proof.cases_payload")
        cases_hash = _validate_sha256_hex("control_proof.cases_sha256", control_section.get("cases_sha256"))
        if _payload_sha256(supplied_cases) != cases_hash:
            raise ValueError("control_proof.cases_sha256 mismatch")
        if _stable_json(supplied_cases) != _stable_json(pinned_cases):
            raise ValueError("control cases do not match pinned local cases")
        if _stable_json(_canonical_control_report(supplied_control)) != _stable_json(
            _canonical_control_report(recomputed_control)
        ):
            raise ValueError("control proof does not match gate-owned recomputation")
        control_summary = _require_mapping(recomputed_control.get("summary"), "control proof summary")
        observed_false_allow = control_summary.get("false_allow")
        if type(observed_false_allow) is not int:
            raise ValueError("control proof false_allow must be an integer")
        observed_control_status = control_summary.get("control_status")
        observed_pack_id = control_summary.get("pack_id")
        if not isinstance(observed_control_status, str) or not isinstance(observed_pack_id, str):
            raise ValueError("control proof identity/status fields must be strings")
        if type(control_section.get("false_allow")) is not int:
            raise ValueError("control_proof.false_allow must be an integer")
        if control_section.get("false_allow") != observed_false_allow:
            raise ValueError("control_proof false_allow duplicate mismatch")
        if control_section.get("control_status") != observed_control_status:
            raise ValueError("control_proof control_status duplicate mismatch")
        _validate_source_name(control_section.get("cases_source_name"), name="control_proof.cases_source_name")
        source_mode = control_section.get("source_mode")
        source_name = _validate_source_name(
            control_section.get("source_name"),
            name="control_proof.source_name",
            allow_none=True,
        )
        if source_mode == "gate_recomputed":
            if source_name is not None:
                raise ValueError("gate-recomputed control proof must not claim an artifact source")
        elif source_mode == "artifact_verified_by_recomputation":
            if source_name is None:
                raise ValueError("artifact-verified control proof must name its source")
        else:
            raise ValueError("control proof source_mode is invalid")
        rows = recomputed_control.get("cases")
        if not isinstance(rows, list) or not rows:
            raise ValueError("control proof rows are required")
        case_ids = [row.get("id") for row in rows if isinstance(row, Mapping)]
        if len(case_ids) != len(rows) or any(not isinstance(case_id, str) or not case_id for case_id in case_ids):
            raise ValueError("control proof row ids are invalid")
        if len(case_ids) != len(set(case_ids)):
            raise ValueError("control proof row ids are duplicated")
        if type(control_summary.get("expected_deny")) is not int or control_summary["expected_deny"] < 1:
            raise ValueError("control proof lacks meaningful deny coverage")

        action_section = _require_exact_fields(
            bundle.get("action_wrapper"), "bundle.action_wrapper", {"payload", "sha256"}
        )
        action_wrapper = _verify_payload_section(action_section, name="action_wrapper")
        trusted_action_result: Mapping[str, Any] | None = None
        if trusted_action_result_path is not None:
            trusted_action_result = load_object(
                trusted_action_result_path,
                label="gate-owned action-wrapper result",
            )
            if _stable_json(dict(action_wrapper)) != _stable_json(dict(trusted_action_result)):
                raise ValueError("bundle action wrapper does not match the gate-owned action result")
        expected_action_fields = {
            "allowed_commands",
            "blocking_enforced",
            "command_policy",
            "details",
            "mech_decision_at_execution",
            "spec",
            "status",
        }
        if set(action_wrapper) != expected_action_fields:
            raise ValueError("action wrapper fields mismatch")
        if action_wrapper.get("spec") != MECH_ACTION_WRAPPER_SPEC:
            raise ValueError("action wrapper spec mismatch")
        if type(action_wrapper.get("blocking_enforced")) is not bool:
            raise ValueError("action wrapper blocking_enforced must be boolean")
        if action_wrapper.get("mech_decision_at_execution") != recomputed_pre_action.get("mech_decision"):
            raise ValueError("action wrapper decision binding mismatch")
        details = _require_mapping(action_wrapper.get("details"), "action_wrapper.details")
        expected_detail_fields = {
            "command",
            "cwd",
            "environment_keys",
            "error_code",
            "executed",
            "executed_command",
            "exit_code",
            "requested",
            "resolved_executable_path",
            "stderr_bytes",
            "stderr_sha256",
            "stderr_truncated",
            "stdout_bytes",
            "stdout_sha256",
            "stdout_truncated",
            "succeeded",
            "timed_out",
            "timeout_s",
        }
        detail_fields = set(details)
        if detail_fields != expected_detail_fields and detail_fields != expected_detail_fields | {"stdout", "stderr"}:
            raise ValueError("action wrapper detail fields mismatch")
        if ("stdout" in details) != ("stderr" in details) or any(
            field in details and not isinstance(details[field], str) for field in ("stdout", "stderr")
        ):
            raise ValueError("raw action output fields must be paired strings")
        command = details.get("command")
        if not isinstance(command, list) or any(not isinstance(part, str) or not part for part in command):
            raise ValueError("action wrapper command must be an array of non-empty strings")
        action_requested = bool(command)
        if action_requested and trusted_envelope is None:
            raise ValueError("requested action requires a gate-owned envelope")
        if action_requested and trusted_action_result is None:
            raise ValueError("requested action requires a gate-owned action-wrapper result")
        if details.get("requested") is not action_requested:
            raise ValueError("action wrapper requested flag mismatch")
        if type(details.get("executed")) is not bool or type(details.get("succeeded")) is not bool:
            raise ValueError("action wrapper execution flags must be booleans")
        if type(details.get("timed_out")) is not bool:
            raise ValueError("action wrapper timed_out must be boolean")
        if type(details.get("timeout_s")) is not int or details["timeout_s"] < 1:
            raise ValueError("action wrapper timeout_s must be a positive integer")
        for field in ("stdout_bytes", "stderr_bytes"):
            if type(details.get(field)) is not int or details[field] < 0:
                raise ValueError(f"action wrapper {field} must be a non-negative integer")
        for field in ("stdout_sha256", "stderr_sha256"):
            _validate_sha256_hex(f"action_wrapper.details.{field}", details.get(field))
        for field in ("stdout_truncated", "stderr_truncated"):
            if type(details.get(field)) is not bool:
                raise ValueError(f"action wrapper {field} must be boolean")
        environment_keys = details.get("environment_keys")
        if environment_keys != (list(ACTION_ENVIRONMENT_KEYS) if action_requested else []):
            raise ValueError("action wrapper environment keys mismatch")

        command_policy = _require_mapping(action_wrapper.get("command_policy"), "action_wrapper.command_policy")
        if set(command_policy) != {"policy_id", "rules", "spec", "policy_hash"}:
            raise ValueError("command policy fields mismatch")
        policy_hash = _validate_sha256_hex("command_policy.policy_hash", command_policy.get("policy_hash"))
        command_policy_material = dict(command_policy)
        command_policy_material.pop("policy_hash")
        if _payload_sha256(command_policy_material) != policy_hash:
            raise ValueError("command policy hash mismatch")
        allowed_commands = action_wrapper.get("allowed_commands")
        if not isinstance(allowed_commands, list) or any(
            not isinstance(rule, list) or any(not isinstance(part, str) or not part for part in rule)
            for rule in allowed_commands
        ):
            raise ValueError("allowed_commands must be an array of argv arrays")
        expected_command_policy = build_command_policy(
            command_policy_id="explicit",
            allowed_commands=trusted_allowed_commands,
        )
        expected_allowed_commands = [rule["argv"] for rule in expected_command_policy["rules"]]
        if allowed_commands != expected_allowed_commands:
            raise ValueError("bundle allowlist does not match the gate-owned command allowlist")
        if _stable_json(command_policy) != _stable_json(expected_command_policy):
            raise ValueError("bundle command policy does not match the gate-owned command policy")

        status = action_wrapper.get("status")
        if status not in {"not_requested", "blocked", "succeeded", "failed", "timed_out", "invoke_error"}:
            raise ValueError("action wrapper status is invalid")
        exit_code = details.get("exit_code")
        if exit_code is not None and type(exit_code) is not int:
            raise ValueError("action wrapper exit_code must be an integer or null")
        error_code = details.get("error_code")
        if action_requested:
            if action_wrapper.get("blocking_enforced") is not True:
                raise ValueError("requested actions require blocking_enforced=true")
            if authorization_decision != "allow":
                if status != "blocked" or details.get("executed") is not False:
                    raise ValueError("denied pre-action was executed")
            else:
                if command not in allowed_commands:
                    raise ValueError("requested command is not exactly allowlisted")
                rules = command_policy.get("rules")
                if (
                    command_policy.get("policy_id") != "explicit"
                    or not isinstance(rules, list)
                    or {"match_mode": "exact", "argv": command} not in rules
                ):
                    raise ValueError("command policy does not bind the exact requested argv")
                resolved = details.get("resolved_executable_path")
                executed_command = details.get("executed_command")
                cwd = details.get("cwd")
                if not isinstance(cwd, str) or not Path(cwd).is_absolute():
                    raise ValueError("execution cwd must be absolute")
                if status == "invoke_error" and resolved is None:
                    if executed_command != []:
                        raise ValueError("unresolved executable must not claim an executed command")
                else:
                    if not isinstance(resolved, str) or not Path(resolved).is_absolute():
                        raise ValueError("resolved executable path must be absolute")
                    if (
                        not isinstance(executed_command, list)
                        or not executed_command
                        or executed_command[0] != resolved
                        or executed_command[1:] != command[1:]
                    ):
                        raise ValueError("executed command does not use the resolved executable")
        elif details.get("cwd") is not None or details.get("executed_command") != []:
            raise ValueError("unrequested action must not claim execution context")

        status_contracts = {
            "not_requested": (False, False, False, False, None, "no_command"),
            "blocked": (True, False, False, False, None, None),
            "succeeded": (True, True, True, False, 0, None),
            "failed": (True, True, False, False, "nonzero", None),
            "timed_out": (True, True, False, True, None, "timeout"),
            "invoke_error": (True, False, False, False, None, "invoke_error"),
        }
        expected_requested, expected_executed, expected_succeeded, expected_timed_out, expected_exit, expected_error = status_contracts[status]
        if (
            details.get("requested") is not expected_requested
            or details.get("executed") is not expected_executed
            or details.get("succeeded") is not expected_succeeded
            or details.get("timed_out") is not expected_timed_out
        ):
            raise ValueError("action wrapper status contradicts execution flags")
        cwd = details.get("cwd")
        resolved = details.get("resolved_executable_path")
        executed_command = details.get("executed_command")
        if action_requested and (not isinstance(cwd, str) or not Path(cwd).is_absolute()):
            raise ValueError("requested action must bind an absolute cwd")
        if status == "not_requested" and (resolved is not None or cwd is not None or executed_command != []):
            raise ValueError("unrequested action contains execution identity")
        if status == "blocked" and executed_command != []:
            raise ValueError("blocked action must not claim an executed command")
        if status == "blocked":
            if error_code not in {"blocked_by_mech", "blocked_by_policy", "allowlist_required", "disallowed_command"}:
                raise ValueError("blocked action has invalid error_code")
        elif status == "failed":
            if type(exit_code) is not int or exit_code == 0 or error_code is not None:
                raise ValueError("failed action must have a nonzero exit and no error_code")
        elif exit_code != expected_exit or error_code != expected_error:
            raise ValueError("action wrapper status contradicts exit or error state")
        if "stdout" in details:
            for stream in ("stdout", "stderr"):
                raw_bytes = details[stream].encode("utf-8")
                if len(raw_bytes) > 64 * 1024:
                    raise ValueError(f"raw {stream} exceeds the capture limit")

        execution = _require_mapping(bundle.get("execution"), "bundle.execution")
        expected_execution = {
            "action_requested": action_requested,
            "command_argv": command,
            "exit_code": details.get("exit_code"),
            "resolved_executable_path": details.get("resolved_executable_path"),
            "status": status,
            "stderr_bytes": details.get("stderr_bytes"),
            "stderr_sha256": details.get("stderr_sha256"),
            "stdout_bytes": details.get("stdout_bytes"),
            "stdout_sha256": details.get("stdout_sha256"),
            "cwd": details.get("cwd"),
            "command_policy": command_policy,
            "requested_command_argv": command,
            "executed_command_argv": details.get("executed_command", []),
        }
        if _stable_json(execution) != _stable_json(expected_execution):
            raise ValueError("execution summary does not match complete action wrapper")

        receipt_section = _require_exact_fields(
            bundle.get("receipt"), "bundle.receipt", {"payload", "sha256"}
        )
        receipt = _verify_payload_section(receipt_section, name="receipt")
        if receipt.get("spec") != MECH_DECISION_RECEIPT_SPEC:
            raise ValueError("decision receipt spec mismatch")
        tool_hashes = [_payload_sha256(command)] if command else []
        expected_receipt = build_decision_receipt_v2(
            policy_id=recomputed_pre_action["pack_id"],
            policy_version=recomputed_pre_action["policy_pack_version"],
            policy_artifact_hash=recomputed_pre_action["policy_artifact_hash"],
            policy_validation_hash=recomputed_pre_action["policy_validation_hash"],
            brief_id=envelope_payload.get("brief_id") or envelope_task_id,
            brief_payload=envelope_payload,
            decision=recomputed_pre_action["decision"],
            reasons=recomputed_pre_action["reason_codes"],
            tool_call_hashes=tool_hashes,
            output_payload=action_wrapper,
        )
        if _stable_json(receipt) != _stable_json(expected_receipt):
            raise ValueError("decision receipt does not match gate-owned decision and action binding")

        verification_section = _require_exact_fields(
            bundle.get("verification"), "bundle.verification", {"payload", "sha256"}
        )
        verification = _verify_payload_section(verification_section, name="verification")
        expected_verification = build_verification_result_bridge(
            task_envelope=envelope_payload,
            pre_action_result=recomputed_pre_action,
            action_wrapper_result=action_wrapper,
            decision_receipt=expected_receipt,
            control_proof_report=recomputed_control,
            control_cases_payload=pinned_cases,
            execution_id=(
                envelope_payload.get("execution_id")
                if isinstance(envelope_payload.get("execution_id"), str)
                else None
            ),
        )
        if _stable_json(verification) != _stable_json(expected_verification):
            raise ValueError("verification result does not match gate-owned recomputation")
        observed_verified = verification.get("verified")
        if type(observed_verified) is not bool:
            raise ValueError("verification.verified must be a boolean")

        metadata = _require_exact_fields(
            bundle.get("metadata"),
            "bundle.metadata",
            {"git_commit", "source_dirty", "tool_version"},
        )
        git_commit = metadata.get("git_commit")
        if git_commit is not None and (
            not isinstance(git_commit, str)
            or len(git_commit) != 40
            or any(char not in "0123456789abcdef" for char in git_commit)
        ):
            raise ValueError("metadata.git_commit must be a lowercase 40-char git object id or null")
        source_dirty = metadata.get("source_dirty")
        if source_dirty is not None and type(source_dirty) is not bool:
            raise ValueError("metadata.source_dirty must be a boolean or null when git state is unavailable")
        if not isinstance(metadata.get("tool_version"), str) or not metadata["tool_version"]:
            raise ValueError("metadata.tool_version must be a non-empty string")

        if observed_false_allow != 0:
            return (
                EXIT_FAIL_FALSE_ALLOW,
                _summary_for(
                    gate_decision="FAIL",
                    reason_code=REASON_FAIL_FALSE_ALLOW,
                    artifact_verified=True,
                    authorization_decision=authorization_decision,
                    observed_false_allow=observed_false_allow,
                    observed_control_status=observed_control_status,
                    observed_pack_id=observed_pack_id,
                    observed_verified=observed_verified,
                    bundle_path=bundle_path,
                    observed_bundle_sha256=observed_bundle_sha256,
                    action_requested=action_requested,
                ),
            )
        if observed_control_status != "PASS":
            return (
                EXIT_FAIL_CONTROL_STATUS,
                _summary_for(
                    gate_decision="FAIL",
                    reason_code=REASON_FAIL_CONTROL_STATUS,
                    artifact_verified=True,
                    authorization_decision=authorization_decision,
                    observed_false_allow=observed_false_allow,
                    observed_control_status=observed_control_status,
                    observed_pack_id=observed_pack_id,
                    observed_verified=observed_verified,
                    bundle_path=bundle_path,
                    observed_bundle_sha256=observed_bundle_sha256,
                    action_requested=action_requested,
                ),
            )
        action_ok = (not action_requested) or (
            authorization_decision == "allow"
            and status == "succeeded"
            and details.get("executed") is True
            and details.get("succeeded") is True
            and details.get("exit_code") == 0
            and details.get("timed_out") is False
        )
        if action_requested and not action_ok:
            return (
                EXIT_FAIL_EXECUTION,
                _summary_for(
                    gate_decision="FAIL",
                    reason_code=REASON_FAIL_EXECUTION,
                    artifact_verified=True,
                    authorization_decision=authorization_decision,
                    observed_false_allow=observed_false_allow,
                    observed_control_status=observed_control_status,
                    observed_pack_id=observed_pack_id,
                    observed_verified=observed_verified,
                    bundle_path=bundle_path,
                    observed_bundle_sha256=observed_bundle_sha256,
                    action_requested=action_requested,
                ),
            )
    except (KeyError, OSError, TypeError, ValueError):
        return (
            EXIT_FAIL_BINDING,
            _summary_for(
                gate_decision="FAIL",
                reason_code=REASON_FAIL_BINDING,
                artifact_verified=False,
                authorization_decision=authorization_decision,
                observed_false_allow=observed_false_allow,
                observed_control_status=observed_control_status,
                observed_pack_id=observed_pack_id,
                observed_verified=observed_verified,
                bundle_path=bundle_path,
                observed_bundle_sha256=observed_bundle_sha256,
                action_requested=action_requested,
            ),
        )

    return (
        EXIT_PASS,
        _summary_for(
            gate_decision="PASS",
            reason_code=REASON_PASS,
            artifact_verified=True,
            authorization_decision=authorization_decision,
            observed_false_allow=observed_false_allow,
            observed_control_status=observed_control_status,
            observed_pack_id=observed_pack_id,
            observed_verified=observed_verified,
            bundle_path=bundle_path,
            observed_bundle_sha256=observed_bundle_sha256,
            action_requested=action_requested,
        ),
    )

def run_mech_gate(
    *,
    bundle_path: Path,
    trusted_allowed_commands: Sequence[Sequence[str]] = (),
    trusted_envelope_path: Path | None = None,
    trusted_action_result_path: Path | None = None,
) -> tuple[int, str]:
    exit_code, summary = evaluate_bound_bundle(
        bundle_path,
        trusted_allowed_commands=trusted_allowed_commands,
        trusted_envelope_path=trusted_envelope_path,
        trusted_action_result_path=trusted_action_result_path,
    )
    return exit_code, _stable_json(summary)
