from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Mapping, Sequence

from .code_policy import CODE_POLICY_REPORT_SPEC
from .mech_gate import MECH_GATE_SCOPE, evaluate_bound_bundle, validate_mech_gate_summary
from .strict_json import canonical_dumps, load_object, write


PACKET_GATE_ADAPTER_RESULT_SPEC = "packet-gate-adapter-result.v1"
PACKET_GATE_ADAPTER_ENGINE = "glass-clerk"


def _read_json_obj(path: Path) -> dict[str, Any]:
    return load_object(path)


def _artifact_ref(path: Path) -> str:
    return f"adapter_reports:{str(path)}"


def _reason_code(token: str) -> str:
    normalized = re.sub(r"[^a-z0-9_]+", "_", str(token).strip().lower()).strip("_")
    return f"authority.{normalized or 'unknown'}"


def _status_from_pre_action(payload: Mapping[str, Any]) -> str:
    decision = payload.get("mech_decision") or payload.get("decision")
    if not isinstance(decision, str):
        return "error"
    decision = decision.strip().lower()
    if decision == "allow":
        return "hold"
    if decision in {"deny", "require_approval", "escalate"}:
        return "hold"
    return "error"


def gate_bundle_path(artifact_path: Path, payload: Mapping[str, Any]) -> Path:
    raw = payload.get("bundle_path")
    if not isinstance(raw, str) or not raw:
        raise ValueError("authorized mech-gate result is missing bundle_path")
    return artifact_path.parent / raw


def _reproduce_authorized_gate(
    *,
    payload: Mapping[str, Any],
    artifact_path: Path,
    trusted_allowed_commands: Sequence[Sequence[str]],
    trusted_envelope_path: Path | None,
    trusted_action_result_path: Path | None,
) -> None:
    exit_code, reproduced = evaluate_bound_bundle(
        gate_bundle_path(artifact_path, payload),
        trusted_allowed_commands=trusted_allowed_commands,
        trusted_envelope_path=trusted_envelope_path,
        trusted_action_result_path=trusted_action_result_path,
    )
    reproduced = dict(reproduced)
    reproduced["bundle_path"] = payload["bundle_path"]
    if (
        exit_code != 0
        or reproduced.get("side_effect_authorized") is not True
        or canonical_dumps(reproduced) != canonical_dumps(dict(payload))
    ):
        raise ValueError("authorized mech-gate result could not be reproduced from its bound bundle")


def _status_from_mech_gate(
    payload: Mapping[str, Any],
    *,
    artifact_path: Path,
    trusted_allowed_commands: Sequence[Sequence[str]],
    trusted_envelope_path: Path | None,
    trusted_action_result_path: Path | None,
) -> str:
    payload = validate_mech_gate_summary(payload)
    gate_decision = str(payload.get("gate_decision") or "").strip().upper()
    reason_code = str(payload.get("reason_code") or "").strip().upper()
    if gate_decision == "PASS" and reason_code == "PASS":
        required = {"artifact_verified", "authorization_decision", "side_effect_authorized", "gate_scope"}
        if not required <= set(payload):
            raise ValueError("mech-gate PASS summary is missing authority fields")
        artifact_verified = payload.get("artifact_verified")
        side_effect_authorized = payload.get("side_effect_authorized")
        authorization_raw = payload.get("authorization_decision")
        if type(artifact_verified) is not bool or type(side_effect_authorized) is not bool:
            raise ValueError("artifact_verified must be a boolean")
        if not isinstance(authorization_raw, str):
            raise ValueError("authorization_decision must be a string")
        authorization_decision = authorization_raw.strip().lower()
        if authorization_decision not in {"allow", "deny", "escalate", "rewrite"}:
            raise ValueError("authorization_decision must be one of: allow, deny, escalate, rewrite")
        if payload.get("gate_scope") != MECH_GATE_SCOPE:
            return "hold"
        if artifact_verified is not True or side_effect_authorized is not True:
            return "hold"
        if authorization_decision == "allow":
            _reproduce_authorized_gate(
                payload=payload,
                artifact_path=artifact_path,
                trusted_allowed_commands=trusted_allowed_commands,
                trusted_envelope_path=trusted_envelope_path,
                trusted_action_result_path=trusted_action_result_path,
            )
            return "pass"
        return "hold"
    if gate_decision == "FAIL":
        return "hold"
    return "error"


def _status_from_code_policy(payload: Mapping[str, Any]) -> str:
    decision = str(payload.get("decision") or "").strip().lower()
    if decision == "allow":
        return "hold"
    if decision == "deny":
        return "hold"
    return "error"


def _reason_codes(payload: Mapping[str, Any], *, status: str) -> list[str]:
    if status == "pass":
        return []
    if payload.get("spec") == "glass_clerk_mech_pre_action_result_v1":
        return ["authority.pre_action_evidence_only"]
    if payload.get("spec") == CODE_POLICY_REPORT_SPEC and payload.get("decision") == "allow":
        return ["authority.code_policy_heuristic_evidence_only"]
    if (
        payload.get("mech_spec") == "glass_clerk_mech_gate_v2"
        and payload.get("gate_decision") == "PASS"
        and payload.get("side_effect_authorized") is False
    ):
        return ["authority.side_effect_not_authorized"]
    raw = payload.get("reason_codes")
    if isinstance(raw, list):
        reasons = [_reason_code(str(item)) for item in raw if str(item).strip()]
    else:
        authorization_decision = str(payload.get("authorization_decision") or "").strip().lower()
        if authorization_decision in {"deny", "escalate", "rewrite"}:
            single = f"authorization_decision:{payload.get('authorization_decision')}"
        else:
            single = payload.get("reason_code") or payload.get("mech_decision") or payload.get("decision")
        reasons = [_reason_code(str(single))] if str(single or "").strip() else []
    if not reasons:
        reasons = [_reason_code(status)]
    return sorted(set(reasons))


def _summary(payload: Mapping[str, Any], *, status: str) -> str:
    spec = str(payload.get("spec") or payload.get("mech_spec") or "glass_clerk_artifact")
    if spec == CODE_POLICY_REPORT_SPEC:
        policy_id = str(payload.get("policy_id") or "code_policy")
        summary = str(payload.get("summary") or "").strip()
        suffix = f": {summary}" if summary else "."
        return f"Glass Clerk {policy_id} authority decision is {status}{suffix}"
    if "task_id" in payload:
        return f"Glass Clerk {spec} authority decision is {status} for task {payload['task_id']}."
    if "bundle_path" in payload:
        if "authorization_decision" in payload:
            return (
                f"Glass Clerk {spec} artifact_verified={payload.get('artifact_verified')} "
                f"for bundle {payload['bundle_path']}; authorization_decision={payload['authorization_decision']} "
                f"maps to authority {status}."
            )
        return f"Glass Clerk {spec} authority gate is {status} for bundle {payload['bundle_path']}."
    return f"Glass Clerk {spec} authority result is {status}."


def build_packet_gate_adapter_result(
    *,
    artifact_path: Path,
    trusted_allowed_commands: Sequence[Sequence[str]] = (),
    trusted_envelope_path: Path | None = None,
    trusted_action_result_path: Path | None = None,
) -> dict[str, Any]:
    payload = _read_json_obj(artifact_path)
    spec = str(payload.get("spec") or "")
    mech_spec = str(payload.get("mech_spec") or "")

    if spec == "glass_clerk_mech_pre_action_result_v1":
        status = _status_from_pre_action(payload)
    elif mech_spec == "glass_clerk_mech_gate_v2":
        status = _status_from_mech_gate(
            payload,
            artifact_path=artifact_path,
            trusted_allowed_commands=trusted_allowed_commands,
            trusted_envelope_path=trusted_envelope_path,
            trusted_action_result_path=trusted_action_result_path,
        )
    elif spec == CODE_POLICY_REPORT_SPEC:
        status = _status_from_code_policy(payload)
    else:
        raise ValueError("artifact must be a mech-shadow pre-action result, mech-gate summary, or code-policy report")

    return {
        "adapter": "authority",
        "engine": PACKET_GATE_ADAPTER_ENGINE,
        "input_kind": "live_source_tree",
        "evidence_refs": [_artifact_ref(artifact_path)],
        "reason_codes": _reason_codes(payload, status=status),
        "schema_version": PACKET_GATE_ADAPTER_RESULT_SPEC,
        "source_kind": "replayed_engine",
        "status": status,
        "summary": _summary(payload, status=status),
    }


def attach_adapter_result_to_receipt(
    *,
    receipt_path: Path,
    adapter_result: Mapping[str, Any],
    output_path: Path,
    artifact_path: Path,
) -> dict[str, Any]:
    receipt = _read_json_obj(receipt_path)
    evidence = receipt.setdefault("evidence", {})
    if not isinstance(evidence, dict):
        raise ValueError("receipt.evidence must be an object")
    reports = evidence.setdefault("adapter_reports", [])
    if not isinstance(reports, list):
        raise ValueError("receipt.evidence.adapter_reports must be a list when present")
    report_path = str(artifact_path)
    if not any(isinstance(item, dict) and item.get("path") == report_path for item in reports):
        reports.append(
            {
                "id": "glass_clerk_authority",
                "path": report_path,
                "status": str(adapter_result.get("status") or ""),
                "summary": str(adapter_result.get("summary") or ""),
            }
        )

    adapter_results = receipt.setdefault("adapter_results", [])
    if not isinstance(adapter_results, list):
        raise ValueError("receipt.adapter_results must be a list when present")
    adapter_results.append(dict(adapter_result))

    write(output_path, receipt)
    return receipt
