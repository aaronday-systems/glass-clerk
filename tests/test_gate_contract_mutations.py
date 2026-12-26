from __future__ import annotations

from pathlib import Path

import pytest

from glass_clerk.mech_gate import EXIT_FAIL_BINDING, evaluate_bound_bundle, validate_mech_gate_summary
from glass_clerk.strict_json import load_object, sha256_hex, write


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("patch", [
    {"bundle_path": ""}, {"bundle_path": False}, {"artifact_verified": 1},
    {"observed_verified": 1}, {"observed_false_allow": False}, {"observed_pack_id": ""},
    {"observed_pack_id": 7}, {"observed_control_status": False}, {"authorization_decision": "unknown"},
    {"side_effect_authorized": 1}, {"gate_decision": "FAIL"}, {"reason_code": "FAIL_BINDING"},
    {"artifact_verified": False}, {"observed_verified": False}, {"observed_false_allow": 1},
    {"observed_bundle_sha256": "g" * 64}, {"observed_bundle_sha256": "a" * 63},
    {"side_effect_authorized": True, "authorization_decision": "deny"},
])
def test_gate_summary_rejects_malformed_or_contradictory_evidence(patch: dict) -> None:
    summary = load_object(ROOT / "artifacts/mech_gate_summary.json")
    with pytest.raises(ValueError):
        validate_mech_gate_summary(summary | patch)


@pytest.mark.parametrize("patch", [
    {"git_commit": "g" * 40}, {"git_commit": "a" * 39}, {"git_commit": False},
    {"source_dirty": "false"}, {"tool_version": ""}, {"tool_version": False},
])
def test_rehashed_bundle_cannot_hide_invalid_provenance(tmp_path: Path, patch: dict) -> None:
    bundle = load_object(ROOT / "artifacts/mech_bound_bundle.json")
    bundle["metadata"].update(patch)
    bundle.pop("bundle_sha256")
    bundle["bundle_sha256"] = sha256_hex(bundle)
    path = tmp_path / "bundle.json"
    write(path, bundle)
    exit_code, summary = evaluate_bound_bundle(path)
    assert exit_code == EXIT_FAIL_BINDING
    assert summary["side_effect_authorized"] is False


def test_gate_accepts_valid_optional_git_provenance(tmp_path: Path) -> None:
    bundle = load_object(ROOT / "artifacts/mech_bound_bundle.json")
    bundle["metadata"].update(git_commit="a" * 40, source_dirty=False)
    bundle.pop("bundle_sha256")
    bundle["bundle_sha256"] = sha256_hex(bundle)
    path = tmp_path / "bundle.json"
    write(path, bundle)
    exit_code, summary = evaluate_bound_bundle(path)
    assert exit_code == 0
    assert summary["artifact_verified"] is True
    assert summary["side_effect_authorized"] is False
