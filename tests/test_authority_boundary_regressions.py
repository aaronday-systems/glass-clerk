from __future__ import annotations

import hashlib
import json
import shlex
import sys
from pathlib import Path

import pytest

from glass_clerk.antigravity import envelope_from_control_plane_preflight
from glass_clerk.cli import _parse_fields, _validate_json_schema
from glass_clerk.mech_gate import EXIT_FAIL_BINDING, run_mech_gate
from glass_clerk.mech_integration import run_action_wrapper, run_shadow_mech_flow, write_json
from glass_clerk.packet_gate_adapter import build_packet_gate_adapter_result


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _canonical_hash(value: object) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _rehash_bundle(bundle: dict[str, object]) -> None:
    bundle["bundle_sha256"] = None
    canonical = dict(bundle)
    canonical.pop("bundle_sha256", None)
    bundle["bundle_sha256"] = _canonical_hash(canonical)


def _denied_envelope(path: Path) -> None:
    write_json(
        path,
        {
            "spec": "glass_clerk_mech_task_envelope_v1",
            "task_id": "AUTHORITY-DENY-001",
            "form_id": "vendor-onboarding-v1",
            "pack_id": "vendor_onboarding_b_global_v1",
            "fields": {
                "company_name": "Denied Example",
                "tax_id": "TAX-001",
                "country_code": "GB",
            },
            "action": {"requires_approval": False, "risk_level": "low"},
        },
    )


def _marker_command(marker: Path, *, exit_code: int = 0) -> tuple[str, list[str]]:
    script = (
        "from pathlib import Path; "
        f"Path({str(marker)!r}).write_text('invoked', encoding='utf-8'); "
        f"raise SystemExit({exit_code})"
    )
    argv = [sys.executable, "-c", script]
    return shlex.join(argv), argv


def _control_cases() -> Path:
    return _repo_root() / "demo" / "control_cases_vendor_onboarding_b_global_v1.json"


def test_self_hashed_denial_cannot_be_rewritten_into_authority(tmp_path: Path) -> None:
    envelope = tmp_path / "denied-envelope.json"
    bundle_path = tmp_path / "mutated-bundle.json"
    _denied_envelope(envelope)
    out = run_shadow_mech_flow(envelope_path=envelope, control_cases_path=_control_cases())
    assert out["pre_action_result"]["mech_decision"] == "deny"

    bundle = out["bound_bundle"]
    receipt = bundle["receipt"]["payload"]
    receipt["decision"] = "allow"
    bundle["receipt"]["sha256"] = _canonical_hash(receipt)
    _rehash_bundle(bundle)
    write_json(bundle_path, bundle)

    exit_code, summary_json = run_mech_gate(bundle_path=bundle_path)
    summary = json.loads(summary_json)

    assert exit_code == EXIT_FAIL_BINDING
    assert summary["side_effect_authorized"] is False


def test_summary_only_control_proof_never_invokes_action(tmp_path: Path) -> None:
    envelope = tmp_path / "envelope.json"
    control_report = tmp_path / "summary-only.json"
    marker = tmp_path / "marker.txt"
    write_json(
        envelope,
        {
            "spec": "glass_clerk_mech_task_envelope_v1",
            "task_id": "AUTHORITY-ALLOW-001",
            "form_id": "vendor-onboarding-v1",
            "pack_id": "vendor_onboarding_b_global_v1",
            "fields": {
                "company_name": "Allowed Example",
                "tax_id": "TAX-001",
                "country_code": "GB",
                "billing_email": "ops@example.test",
            },
            "action": {"requires_approval": False, "risk_level": "low"},
        },
    )
    write_json(
        control_report,
        {
            "summary": {
                "pack_id": "vendor_onboarding_b_global_v1",
                "false_allow": 0,
                "control_status": "PASS",
            }
        },
    )
    command, argv = _marker_command(marker)

    with pytest.raises(ValueError):
        run_shadow_mech_flow(
            envelope_path=envelope,
            action_command=command,
            enforce_blocking=True,
            allowed_command_prefixes=[argv],
            require_control_proof_artifact=True,
            control_proof_report_path=control_report,
            control_cases_path=_control_cases(),
        )

    assert not marker.exists()


def _preflight() -> dict[str, object]:
    return {
        "spec": "control_plane.external_service_preflight_receipt.v1",
        "gate_id": "typed-boundary",
        "service_id": "google-antigravity",
        "provider": "google_workspace",
        "action": "connect",
        "allowed": True,
        "status": "allowed",
        "ttl": "1h",
        "acknowledge_exposure": True,
        "data_classes": [{"data_class": "telemetry_metadata"}],
        "scope": [
            {
                "kind": "google_drive_folder",
                "provider": "google_workspace",
                "resource_id": "fixture-folder",
                "flags": ["disposable_workspace"],
            }
        ],
        "source_snapshot": {
            "spec": "GoogleWorkspaceAntigravityPreflightSnapshot_v1",
            "workspace_class": "sanitized_fixture_workspace",
            "drive_scope": "single_disposable_folder",
            "browser_profile_state": "not_exposed",
            "repo_contents": "not_exposed",
            "secret_material": "not_exposed",
        },
    }


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda value: value.update(allowed="false"), id="string_allowed"),
        pytest.param(lambda value: value.update(acknowledge_exposure="false"), id="string_ack"),
        pytest.param(lambda value: value.update(scope=[{}]), id="empty_scope_entry"),
        pytest.param(
            lambda value: value["scope"][0].update(resource_id="https://drive.google.test/private"),
            id="url_like_resource_id",
        ),
        pytest.param(
            lambda value: value.update(data_classes=[{"data_class": "telemetry_metadata"}, {"data_class": "unknown"}]),
            id="mixed_unknown_data",
        ),
        pytest.param(
            lambda value: value["source_snapshot"].update(repo_contents="exposed"),
            id="contradictory_source_snapshot",
        ),
    ],
)
def test_antigravity_malformed_or_contradictory_facts_deny(mutate: object) -> None:
    preflight = _preflight()
    mutate(preflight)  # type: ignore[operator]
    with pytest.raises(ValueError):
        envelope_from_control_plane_preflight(preflight)


def test_raw_pre_action_is_never_adapter_pass(tmp_path: Path) -> None:
    artifact = tmp_path / "pre-action.json"
    write_json(
        artifact,
        {
            "spec": "glass_clerk_mech_pre_action_result_v1",
            "task_id": "legacy",
            "mech_decision": "allow",
        },
    )
    assert build_packet_gate_adapter_result(artifact_path=artifact)["status"] != "pass"


def test_gate_summary_without_side_effect_authority_is_never_adapter_pass(tmp_path: Path) -> None:
    artifact = tmp_path / "gate.json"
    bundle = tmp_path / "missing-bundle.json"
    _, summary_json = run_mech_gate(bundle_path=bundle)
    summary = json.loads(summary_json)
    write_json(
        artifact,
        summary,
    )
    assert build_packet_gate_adapter_result(artifact_path=artifact)["status"] != "pass"


def test_boolean_false_allow_is_not_integer_zero(tmp_path: Path) -> None:
    envelope = tmp_path / "envelope.json"
    bundle_path = tmp_path / "bundle.json"
    _denied_envelope(envelope)
    out = run_shadow_mech_flow(envelope_path=envelope, control_cases_path=_control_cases())
    bundle = out["bound_bundle"]
    bundle["control_proof"]["false_allow"] = False
    bundle["control_proof"]["payload"]["summary"]["false_allow"] = False
    bundle["control_proof"]["sha256"] = _canonical_hash(bundle["control_proof"]["payload"])
    _rehash_bundle(bundle)
    write_json(bundle_path, bundle)

    exit_code, _ = run_mech_gate(bundle_path=bundle_path)
    assert exit_code == EXIT_FAIL_BINDING


def test_bundle_supplied_command_allowlist_cannot_mint_gate_authority(tmp_path: Path) -> None:
    marker = tmp_path / "marker.txt"
    command, argv = _marker_command(marker)
    control_report = tmp_path / "control-proof.json"
    from glass_clerk.control_proof import run_control_proof

    run_control_proof(
        cases_file=_control_cases(),
        output_json=control_report,
        output_md=None,
        output_kpi_json=None,
    )
    out = run_shadow_mech_flow(
        envelope_path=_repo_root() / "demo" / "mech_task_envelope_vendor_onboarding_b_global_v1.json",
        action_command=command,
        enforce_blocking=True,
        allowed_command_prefixes=[argv],
        require_control_proof_artifact=True,
        control_proof_report_path=control_report,
        control_cases_path=_control_cases(),
    )
    bundle_path = tmp_path / "bundle.json"
    write_json(bundle_path, out["bound_bundle"])

    exit_code, summary_json = run_mech_gate(bundle_path=bundle_path)
    summary = json.loads(summary_json)

    assert marker.exists()
    assert exit_code == EXIT_FAIL_BINDING
    assert summary["side_effect_authorized"] is False


def test_action_authority_requires_gate_owned_envelope_and_action_result(tmp_path: Path) -> None:
    marker = tmp_path / "marker.txt"
    command, argv = _marker_command(marker)
    control_report = tmp_path / "control-proof.json"
    from glass_clerk.control_proof import run_control_proof

    run_control_proof(
        cases_file=_control_cases(),
        output_json=control_report,
        output_md=None,
        output_kpi_json=None,
    )
    envelope = _repo_root() / "demo" / "mech_task_envelope_vendor_onboarding_b_global_v1.json"
    out = run_shadow_mech_flow(
        envelope_path=envelope,
        action_command=command,
        enforce_blocking=True,
        allowed_command_prefixes=[argv],
        require_control_proof_artifact=True,
        control_proof_report_path=control_report,
        control_cases_path=_control_cases(),
    )
    bundle_path = tmp_path / "bundle.json"
    action_result_path = tmp_path / "action-wrapper-result.json"
    write_json(bundle_path, out["bound_bundle"])
    write_json(action_result_path, out["action_wrapper_result"])

    exit_code, summary_json = run_mech_gate(
        bundle_path=bundle_path,
        trusted_allowed_commands=[argv],
    )
    summary = json.loads(summary_json)

    assert marker.exists()
    assert exit_code == EXIT_FAIL_BINDING
    assert summary["side_effect_authorized"] is False

    missing_exit, missing_summary_json = run_mech_gate(
        bundle_path=bundle_path,
        trusted_allowed_commands=[argv],
        trusted_envelope_path=tmp_path / "missing-envelope.json",
    )
    assert missing_exit == EXIT_FAIL_BINDING
    assert json.loads(missing_summary_json)["side_effect_authorized"] is False

    missing_action_exit, missing_action_summary_json = run_mech_gate(
        bundle_path=bundle_path,
        trusted_allowed_commands=[argv],
        trusted_envelope_path=envelope,
    )
    assert missing_action_exit == EXIT_FAIL_BINDING
    assert json.loads(missing_action_summary_json)["side_effect_authorized"] is False

    trusted_exit, trusted_summary_json = run_mech_gate(
        bundle_path=bundle_path,
        trusted_allowed_commands=[argv],
        trusted_envelope_path=envelope,
        trusted_action_result_path=action_result_path,
    )
    trusted_summary = json.loads(trusted_summary_json)
    assert trusted_exit == 0
    assert trusted_summary["side_effect_authorized"] is True


def test_fabricated_gate_summary_cannot_become_adapter_pass(tmp_path: Path) -> None:
    artifact = tmp_path / "fabricated-gate.json"
    write_json(
        artifact,
        {
            "artifact_verified": True,
            "authorization_decision": "allow",
            "bundle_path": "missing-bundle.json",
            "gate_decision": "PASS",
            "gate_scope": "side_effect_authority",
            "mech_spec": "glass_clerk_mech_gate_v2",
            "observed_bundle_sha256": "a" * 64,
            "observed_control_status": "PASS",
            "observed_false_allow": 0,
            "observed_pack_id": "vendor_onboarding_b_global_v1",
            "observed_verified": True,
            "reason_code": "PASS",
            "side_effect_authorized": True,
        },
    )

    with pytest.raises(ValueError, match="reproduced"):
        build_packet_gate_adapter_result(artifact_path=artifact)


def test_nonzero_command_is_failed_not_completed(tmp_path: Path) -> None:
    command, argv = _marker_command(tmp_path / "marker.txt", exit_code=9)
    result = run_action_wrapper(
        pre_action_result={"mech_decision": "allow"},
        action_command=command,
        timeout_s=5,
        enforce_blocking=True,
        allowed_command_prefixes=[argv],
    )
    assert result["status"] == "failed"
    assert result["details"]["exit_code"] == 9


def test_json_schema_constraint_is_enforced() -> None:
    errors = _validate_json_schema(
        "x",
        {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "string",
            "minLength": 2,
        },
    )
    assert errors


def test_unsupported_json_schema_constraint_fails_closed() -> None:
    errors = _validate_json_schema(
        "anything",
        {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "madeUpConstraint": False,
            "type": "string",
        },
    )

    assert errors
    assert "unsupported JSON Schema keyword" in errors[0]


def test_external_json_schema_reference_fails_closed() -> None:
    errors = _validate_json_schema(
        "anything",
        {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": "file:///tmp/untrusted-schema.json",
        },
    )

    assert errors == ["$.$ref: only local fragment JSON Schema references are supported"]


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param('{"a":1,"a":2}', id="duplicate_key"),
        pytest.param('{"a":1," a ":2}', id="normalized_key_collision"),
        pytest.param('{"value":NaN}', id="nan"),
        pytest.param('{"value":Infinity}', id="infinity"),
        pytest.param('{"value":-Infinity}', id="negative_infinity"),
    ],
)
def test_cli_json_boundary_rejects_noncanonical_domain(payload: str) -> None:
    with pytest.raises((ValueError, json.JSONDecodeError)):
        _parse_fields(payload)
