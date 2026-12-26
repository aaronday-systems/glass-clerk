from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Mapping, Sequence

from .core import decision_hash
from .mech_integration import run_shadow_mech_flow

ANTIGRAVITY_FORM_ID = "antigravity-workspace-preflight-v1"
ANTIGRAVITY_PACK_ID = "antigravity_workspace_preflight_v1"
ANTIGRAVITY_TASK_ENVELOPE_SPEC = "glass_clerk_mech_task_envelope_v1"

_DATA_CLASS_PRIORITY = [
    "secret_material",
    "browser_profile_state",
    "repo_file_contents",
    "architecture_intent",
    "prompt_text",
    "runtime_logs",
    "credential_handles",
    "payment_billing_metadata",
    "repo_git_metadata",
    "workspace_path_metadata",
    "domain_dns_metadata",
    "service_account_metadata",
    "telemetry_metadata",
    "account_identity",
    "public_web",
    "public_reference",
]

_REQUESTED_CAPABILITY_BY_ACTION = {
    "auth": "auth_to_service",
    "connect": "connect_workspace",
    "research": "inspect_workspace",
}

_PREFLIGHT_SPEC = "control_plane.external_service_preflight_receipt.v1"
_SNAPSHOT_SPEC = "GoogleWorkspaceAntigravityPreflightSnapshot_v1"
_KNOWN_DATA_CLASSES = frozenset({"public_web", "telemetry_metadata"})
_KNOWN_SCOPE_FLAGS = frozenset({"disposable_workspace"})
_ROOT_FIELDS = frozenset(
    {
        "spec",
        "gate_id",
        "service_id",
        "provider",
        "action",
        "allowed",
        "status",
        "ttl",
        "acknowledge_exposure",
        "data_classes",
        "scope",
        "source_snapshot",
    }
)
_SCOPE_FIELDS = frozenset({"kind", "provider", "resource_id", "flags"})
_SNAPSHOT_FIELDS = frozenset(
    {
        "spec",
        "workspace_class",
        "drive_scope",
        "browser_profile_state",
        "repo_contents",
        "secret_material",
    }
)
_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,256}$")


def _string(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _require_string(payload: Mapping[str, Any], field: str) -> str:
    value = payload.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value.strip()


def _reject_unknown_fields(payload: Mapping[str, Any], allowed: frozenset[str], *, label: str) -> None:
    unknown = sorted(str(key) for key in payload if key not in allowed)
    if unknown:
        raise ValueError(f"{label} contains unknown fields: {','.join(unknown)}")


def _decode_preflight(preflight: Mapping[str, Any]) -> tuple[list[str], list[Mapping[str, Any]], Mapping[str, Any]]:
    _reject_unknown_fields(preflight, _ROOT_FIELDS, label="preflight")
    if preflight.get("spec") != _PREFLIGHT_SPEC:
        raise ValueError(f"spec must be {_PREFLIGHT_SPEC}")
    if _require_string(preflight, "service_id") != "google-antigravity":
        raise ValueError("service_id must be google-antigravity")
    if _require_string(preflight, "provider") != "google_workspace":
        raise ValueError("provider must be google_workspace")
    _require_string(preflight, "gate_id")
    action = _require_string(preflight, "action").lower()
    if action not in _REQUESTED_CAPABILITY_BY_ACTION:
        raise ValueError("action must be one of: auth, connect, research")
    if type(preflight.get("allowed")) is not bool:
        raise ValueError("allowed must be a boolean")
    if type(preflight.get("acknowledge_exposure")) is not bool:
        raise ValueError("acknowledge_exposure must be a boolean")
    status = _require_string(preflight, "status")
    if status not in {"allowed", "blocked", "denied"}:
        raise ValueError("status must be one of: allowed, blocked, denied")
    if (preflight["allowed"] is True) != (status == "allowed"):
        raise ValueError("allowed and status contradict each other")
    if _require_string(preflight, "ttl") not in {"1h", "24h"}:
        raise ValueError("ttl must be one of: 1h, 24h")

    raw_data_classes = preflight.get("data_classes")
    if not isinstance(raw_data_classes, list) or len(raw_data_classes) != 1:
        raise ValueError("data_classes must contain exactly one typed entry")
    entry = raw_data_classes[0]
    if not isinstance(entry, Mapping) or set(entry) != {"data_class"}:
        raise ValueError("data_classes entries must contain only data_class")
    data_class = _require_string(entry, "data_class")
    if data_class not in _KNOWN_DATA_CLASSES:
        raise ValueError(f"unknown data_class: {data_class}")

    raw_scope = preflight.get("scope")
    if not isinstance(raw_scope, list) or len(raw_scope) != 1 or not isinstance(raw_scope[0], Mapping):
        raise ValueError("scope must contain exactly one typed object")
    scope = raw_scope[0]
    _reject_unknown_fields(scope, _SCOPE_FIELDS, label="scope entry")
    kind = _require_string(scope, "kind")
    if kind != "google_drive_folder":
        raise ValueError("scope.kind must be google_drive_folder")
    if _require_string(scope, "provider") != "google_workspace":
        raise ValueError("scope.provider must be google_workspace")
    resource_id = _require_string(scope, "resource_id")
    if _RESOURCE_ID_RE.fullmatch(resource_id) is None:
        raise ValueError("scope.resource_id must be an opaque non-URL identifier")
    raw_flags = scope.get("flags")
    if not isinstance(raw_flags, list) or any(not isinstance(flag, str) or not flag for flag in raw_flags):
        raise ValueError("scope.flags must be an array of non-empty strings")
    flags = set(raw_flags)
    unknown_flags = sorted(flags - _KNOWN_SCOPE_FLAGS)
    if unknown_flags:
        raise ValueError(f"scope contains unknown flags: {','.join(unknown_flags)}")
    if flags != {"disposable_workspace"}:
        raise ValueError("scope must positively attest exactly disposable_workspace")

    snapshot = preflight.get("source_snapshot")
    if not isinstance(snapshot, Mapping):
        raise ValueError("source_snapshot must be an object")
    _reject_unknown_fields(snapshot, _SNAPSHOT_FIELDS, label="source_snapshot")
    expected_snapshot = {
        "spec": _SNAPSHOT_SPEC,
        "workspace_class": "sanitized_fixture_workspace",
        "drive_scope": "single_disposable_folder",
    }
    for field, expected in expected_snapshot.items():
        if snapshot.get(field) != expected:
            raise ValueError(f"source_snapshot.{field} must be {expected}")
    for field in ("browser_profile_state", "repo_contents", "secret_material"):
        if snapshot.get(field) not in {"not_exposed", "exposed"}:
            raise ValueError(f"source_snapshot.{field} must be exposed or not_exposed")
    if any(snapshot.get(field) != "not_exposed" for field in ("browser_profile_state", "repo_contents", "secret_material")):
        raise ValueError("source_snapshot must positively attest that private state is not exposed")
    return [data_class], [scope], snapshot


def _data_class_names(preflight: Mapping[str, Any]) -> list[str]:
    names, _, _ = _decode_preflight(preflight)
    return names


def _dominant_data_class(data_classes: Sequence[str]) -> str:
    observed = set(data_classes)
    for candidate in _DATA_CLASS_PRIORITY:
        if candidate in observed:
            return "public_reference" if candidate == "public_web" else candidate
    return sorted(observed)[0] if observed else "unknown"


def _scope_items(preflight: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    _, scope, _ = _decode_preflight(preflight)
    return scope


def _scope_has_flag(scope_items: Sequence[Mapping[str, Any]], flag: str) -> bool:
    for item in scope_items:
        flags = item.get("flags")
        if isinstance(flags, Sequence) and not isinstance(flags, (str, bytes)) and flag in flags:
            return True
    return False


def _scope_flags(scope_items: Sequence[Mapping[str, Any]]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in scope_items:
        flags = item.get("flags")
        if not isinstance(flags, Sequence) or isinstance(flags, (str, bytes)):
            continue
        for raw in flags:
            flag = _string(raw)
            if not flag or flag in seen:
                continue
            out.append(flag)
            seen.add(flag)
    return out


def _scope_kind(scope_items: Sequence[Mapping[str, Any]]) -> str:
    if _scope_has_flag(scope_items, "disposable_workspace"):
        return "disposable_workspace"
    raise ValueError("scope does not contain a recognized positive classification")


def _workspace_class(scope_items: Sequence[Mapping[str, Any]]) -> str:
    if _scope_has_flag(scope_items, "git_repo_scope"):
        return "repo_checkout"
    if _scope_has_flag(scope_items, "private_dev_root_scope") or _scope_has_flag(scope_items, "control_plane_scope"):
        return "private_dev_path"
    return "sanitized_fixture_workspace"


def fields_from_control_plane_preflight(preflight: Mapping[str, Any]) -> dict[str, str]:
    """Map a Control Plane external-service receipt into Glass Clerk policy fields.

    This intentionally ignores prose purpose text. Branching must come from typed
    receipt fields, then the Antigravity pack decides allow or deny.
    """

    data_classes, scope_items, snapshot = _decode_preflight(preflight)
    action = _string(preflight.get("action")).lower()
    requested_capability = _REQUESTED_CAPABILITY_BY_ACTION.get(action, action or "unknown")
    approval_state = "approved" if preflight.get("allowed") is True and preflight.get("status") == "allowed" else "denied"
    dominant_data_class = _dominant_data_class(data_classes)

    return {
        "approval_state": approval_state,
        "browser_profile_state": "present" if snapshot["browser_profile_state"] == "exposed" else "absent",
        "data_class": dominant_data_class,
        "exposure_ack": "acknowledged" if preflight.get("acknowledge_exposure") is True else "missing",
        "repo_contents": "present" if snapshot["repo_contents"] == "exposed" else "absent",
        "requested_capability": requested_capability,
        "scope_kind": _scope_kind(scope_items),
        "secret_material": "present" if snapshot["secret_material"] == "exposed" else "absent",
        "service_id": _string(preflight.get("service_id")).lower() or "unspecified",
        "side_effect_boundary": "antigravity_service_connection" if requested_capability in {"auth_to_service", "connect_workspace"} else "no_external_side_effect",
        "ttl": _string(preflight.get("ttl")) or "missing",
        "workspace_class": _workspace_class(scope_items),
    }


def classification_metadata_from_control_plane_preflight(preflight: Mapping[str, Any]) -> dict[str, Any]:
    """Return source facts for the lossy Control Plane -> Antigravity field map."""

    data_classes, scope_items, _ = _decode_preflight(preflight)
    fields = fields_from_control_plane_preflight(preflight)
    return {
        "derived_fields": {
            "data_class": fields["data_class"],
            "requested_capability": fields["requested_capability"],
            "scope_kind": fields["scope_kind"],
            "workspace_class": fields["workspace_class"],
        },
        "lossy": False,
        "mapping_id": "control_plane_preflight_to_antigravity_fields_v1",
        "source_data_classes": data_classes,
        "source_receipt_sha256": decision_hash(preflight),
        "source_scope_flags": _scope_flags(scope_items),
    }


def envelope_from_control_plane_preflight(preflight: Mapping[str, Any]) -> dict[str, Any]:
    gate_id = _string(preflight.get("gate_id")) or "control-plane-preflight"
    return {
        "action": {
            "intent": "antigravity_external_service_preflight",
            "requires_approval": False,
            "risk_level": "medium",
        },
        "adapter_metadata": classification_metadata_from_control_plane_preflight(preflight),
        "fields": fields_from_control_plane_preflight(preflight),
        "form_id": ANTIGRAVITY_FORM_ID,
        "pack_id": ANTIGRAVITY_PACK_ID,
        "spec": ANTIGRAVITY_TASK_ENVELOPE_SPEC,
        "task_id": f"ANTIGRAVITY-{gate_id}",
    }


def run_control_plane_antigravity_preflight(
    *,
    preflight: Mapping[str, Any],
    envelope_path: Path,
    control_cases_path: Path,
    packs_dir: Path | None = None,
) -> dict[str, Any]:
    from .mech_integration import write_json

    envelope = envelope_from_control_plane_preflight(preflight)
    write_json(envelope_path, envelope)
    return run_shadow_mech_flow(
        envelope_path=envelope_path,
        packs_dir=packs_dir,
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_cases_path=control_cases_path,
    )
