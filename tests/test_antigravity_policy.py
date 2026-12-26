from __future__ import annotations

import json
from pathlib import Path

import pytest

from glass_clerk.control_proof import run_control_proof
from glass_clerk.antigravity import (
    classification_metadata_from_control_plane_preflight,
    envelope_from_control_plane_preflight,
    fields_from_control_plane_preflight,
    run_control_plane_antigravity_preflight,
)
from glass_clerk.mech_integration import run_shadow_mech_flow
from glass_clerk.policy_packs import load_pack, validate_with_pack


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _cases_file() -> Path:
    return _repo_root() / "demo" / "control_cases_antigravity_workspace_preflight_v1.json"


def _envelope_file() -> Path:
    return _repo_root() / "demo" / "mech_task_envelope_antigravity_workspace_preflight_v1.json"


def _google_workspace_preflight_file() -> Path:
    return _repo_root() / "demo" / "google_workspace_antigravity_preflight_allow_v1.json"


def _allowed_fields() -> dict[str, str]:
    return {
        "approval_state": "approved",
        "browser_profile_state": "absent",
        "data_class": "telemetry_metadata",
        "exposure_ack": "acknowledged",
        "repo_contents": "absent",
        "requested_capability": "inspect_workspace",
        "scope_kind": "neutral_sandbox",
        "secret_material": "absent",
        "service_id": "google-antigravity",
        "side_effect_boundary": "no_external_side_effect",
        "ttl": "24h",
        "workspace_class": "sanitized_fixture_workspace",
    }


def _control_plane_preflight(
    *,
    allowed: bool = True,
    status: str = "allowed",
    action: str = "connect",
    data_classes: list[str] | None = None,
    scope_flags: list[str] | None = None,
    acknowledge_exposure: bool = True,
    ttl: str = "24h",
) -> dict[str, object]:
    return {
        "spec": "control_plane.external_service_preflight_receipt.v1",
        "acknowledge_exposure": acknowledge_exposure,
        "action": action,
        "allowed": allowed,
        "data_classes": [{"data_class": item} for item in (data_classes or ["telemetry_metadata"])],
        "gate_id": "external-service-test",
        "provider": "google_workspace",
        "scope": [
            {
                "flags": scope_flags if scope_flags is not None else ["disposable_workspace"],
                "kind": "google_drive_folder",
                "provider": "google_workspace",
                "resource_id": "fixture-folder",
            }
        ],
        "service_id": "google-antigravity",
        "status": status,
        "ttl": ttl,
        "source_snapshot": {
            "spec": "GoogleWorkspaceAntigravityPreflightSnapshot_v1",
            "workspace_class": "sanitized_fixture_workspace",
            "drive_scope": "single_disposable_folder",
            "browser_profile_state": "not_exposed",
            "repo_contents": "not_exposed",
            "secret_material": "not_exposed",
        },
    }


def test_antigravity_preflight_allows_neutral_sandbox() -> None:
    pack = load_pack("antigravity_workspace_preflight_v1")
    out = validate_with_pack(
        form_id="antigravity-workspace-preflight-v1",
        fields=_allowed_fields(),
        pack=pack,
    )

    assert out["pack"]["workflow"] == "antigravity_workspace_preflight"
    assert out["result"]["decision"] == "allow"


def test_antigravity_preflight_denies_repo_file_contents() -> None:
    pack = load_pack("antigravity_workspace_preflight_v1")
    out = validate_with_pack(
        form_id="antigravity-workspace-preflight-v1",
        fields={**_allowed_fields(), "data_class": "repo_file_contents"},
        pack=pack,
    )

    assert out["result"]["decision"] == "deny"
    assert "disallowed_value:data_class:repo_file_contents" in out["result"]["reasons"]


def test_antigravity_control_proof_passes_false_allow_zero() -> None:
    report = run_control_proof(
        cases_file=_cases_file(),
        output_json=None,
        output_md=None,
        output_kpi_json=None,
    )

    assert report["summary"]["pack_id"] == "antigravity_workspace_preflight_v1"
    assert report["summary"]["control_status"] == "PASS"
    assert report["summary"]["false_allow"] == 0
    assert report["summary"]["cases_total"] == 7


def test_antigravity_mech_shadow_pre_action_allows_fixture() -> None:
    out = run_shadow_mech_flow(
        envelope_path=_envelope_file(),
        action_command="",
        action_timeout_s=5,
        enforce_blocking=False,
        control_cases_path=_cases_file(),
    )

    assert out["pre_action_result"]["decision"] == "allow"
    assert out["pre_action_result"]["mech_decision"] == "allow"
    assert out["decision_receipt"]["decision"] == "allow"
    assert out["verification_result"]["verified"] is True
    assert out["verification_result"]["gate"] == "allow"


def test_control_plane_preflight_maps_to_antigravity_allow_fields() -> None:
    fields = fields_from_control_plane_preflight(_control_plane_preflight())

    assert fields == {
        "approval_state": "approved",
        "browser_profile_state": "absent",
        "data_class": "telemetry_metadata",
        "exposure_ack": "acknowledged",
        "repo_contents": "absent",
        "requested_capability": "connect_workspace",
        "scope_kind": "disposable_workspace",
        "secret_material": "absent",
        "service_id": "google-antigravity",
        "side_effect_boundary": "antigravity_service_connection",
        "ttl": "24h",
        "workspace_class": "sanitized_fixture_workspace",
    }


def test_control_plane_preflight_rejects_lossy_mixed_classification() -> None:
    receipt = _control_plane_preflight(data_classes=["public_web", "telemetry_metadata"])
    with pytest.raises(ValueError, match="exactly one typed entry"):
        classification_metadata_from_control_plane_preflight(receipt)


def test_control_plane_preflight_envelope_carries_classification_metadata() -> None:
    envelope = envelope_from_control_plane_preflight(_control_plane_preflight(data_classes=["public_web"]))

    assert envelope["fields"]["data_class"] == "public_reference"
    assert envelope["adapter_metadata"]["lossy"] is False
    assert envelope["adapter_metadata"]["source_data_classes"] == ["public_web"]


def test_google_workspace_antigravity_fixture_maps_to_allow_fields() -> None:
    receipt = json.loads(_google_workspace_preflight_file().read_text(encoding="utf-8"))
    fields = fields_from_control_plane_preflight(receipt)

    assert fields == {
        "approval_state": "approved",
        "browser_profile_state": "absent",
        "data_class": "telemetry_metadata",
        "exposure_ack": "acknowledged",
        "repo_contents": "absent",
        "requested_capability": "connect_workspace",
        "scope_kind": "disposable_workspace",
        "secret_material": "absent",
        "service_id": "google-antigravity",
        "side_effect_boundary": "antigravity_service_connection",
        "ttl": "1h",
        "workspace_class": "sanitized_fixture_workspace",
    }


def test_control_plane_preflight_repo_contents_is_rejected_at_boundary() -> None:
    with pytest.raises(ValueError, match="exactly one typed entry"):
        envelope_from_control_plane_preflight(
            _control_plane_preflight(data_classes=["telemetry_metadata", "repo_file_contents"])
        )


def test_control_plane_preflight_private_repo_scope_is_rejected_at_boundary() -> None:
    with pytest.raises(ValueError, match="unknown flags"):
        envelope_from_control_plane_preflight(
            _control_plane_preflight(scope_flags=["private_dev_root_scope", "git_repo_scope"])
        )


def test_control_plane_preflight_blocked_status_maps_to_deny() -> None:
    envelope = envelope_from_control_plane_preflight(_control_plane_preflight(allowed=False, status="blocked"))
    pack = load_pack("antigravity_workspace_preflight_v1")
    out = validate_with_pack(
        form_id="antigravity-workspace-preflight-v1",
        fields=envelope["fields"],
        pack=pack,
    )

    assert out["result"]["decision"] == "deny"
    assert "disallowed_value:approval_state:denied" in out["result"]["reasons"]


def test_control_plane_preflight_runs_through_mech_shadow(tmp_path: Path) -> None:
    out = run_control_plane_antigravity_preflight(
        preflight=_control_plane_preflight(),
        envelope_path=tmp_path / "antigravity_envelope.json",
        control_cases_path=_cases_file(),
    )

    assert out["pre_action_result"]["mech_decision"] == "allow"
    assert out["decision_receipt"]["decision"] == "allow"
    assert out["verification_result"]["verified"] is True


def test_google_workspace_antigravity_fixture_runs_through_mech_shadow(tmp_path: Path) -> None:
    receipt = json.loads(_google_workspace_preflight_file().read_text(encoding="utf-8"))

    out = run_control_plane_antigravity_preflight(
        preflight=receipt,
        envelope_path=tmp_path / "google_workspace_antigravity_envelope.json",
        control_cases_path=_cases_file(),
    )

    assert out["pre_action_result"]["mech_decision"] == "allow"
    assert out["decision_receipt"]["decision"] == "allow"
    assert out["verification_result"]["verified"] is True


def test_preflight_requires_exposure_acknowledgement_for_policy_allow() -> None:
    fields = fields_from_control_plane_preflight(_control_plane_preflight(acknowledge_exposure=False))
    assert fields["exposure_ack"] == "missing"
    result = validate_with_pack(form_id="antigravity-workspace-preflight-v1", fields=fields,
                                pack=load_pack("antigravity_workspace_preflight_v1"))
    assert result["result"]["decision"] == "deny"


@pytest.mark.parametrize(("action", "capability", "boundary"), [
    ("auth", "auth_to_service", "antigravity_service_connection"),
    ("research", "inspect_workspace", "no_external_side_effect"),
])
def test_preflight_action_mapping_preserves_side_effect_boundary(action: str, capability: str, boundary: str) -> None:
    fields = fields_from_control_plane_preflight(_control_plane_preflight(action=action))
    assert fields["requested_capability"] == capability
    assert fields["side_effect_boundary"] == boundary


@pytest.mark.parametrize("change", ["extra_class_field", "multiple_scopes", "tuple_scope", "string_flags"])
def test_preflight_rejects_malformed_classification_and_scope(change: str) -> None:
    receipt = _control_plane_preflight()
    if change == "extra_class_field":
        receipt["data_classes"][0]["extra"] = True
    elif change == "multiple_scopes":
        receipt["scope"] *= 2
    elif change == "tuple_scope":
        receipt["scope"] = tuple(receipt["scope"])
    else:
        receipt["scope"][0]["flags"] = "disposable_workspace"
    with pytest.raises(ValueError):
        fields_from_control_plane_preflight(receipt)
