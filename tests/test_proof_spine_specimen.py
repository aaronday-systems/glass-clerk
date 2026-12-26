from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from glass_clerk import cli
from glass_clerk.core import stable_dumps
from glass_clerk.proof_spine_specimen import (
    PROOF_SPINE_SENTENCE,
    run_proof_spine_specimen,
)


EXPECTED_FILES = [
    "instruction.json",
    "preflight_decision.json",
    "action_result.json",
    "output_artifact.json",
    "verification_result.json",
    "authority_assertion.json",
    "postflight_decision.json",
    "final_packet.json",
    "summary.md",
]


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_proof_spine_specimen_emits_chain_of_custody_artifacts(tmp_path: Path) -> None:
    summary = run_proof_spine_specimen(output_dir=tmp_path)

    assert summary["scenario_id"] == "minimum_agent_handoff_v1"
    assert summary["decision"] == "allow"
    assert summary["reason_code"] == "PASS"
    for name in EXPECTED_FILES:
        assert (tmp_path / name).exists()

    final_packet = _load(tmp_path / "final_packet.json")
    custody = final_packet["chain_of_custody"]
    assert final_packet["sentence"] == PROOF_SPINE_SENTENCE
    assert custody["instruction"]["sha256"]
    assert custody["output_artifact"]["sha256"]
    assert custody["verification_result"]["verified"] is True
    assert final_packet["claim_boundaries"]["supported"] == [
        "instruction_hash_binding",
        "output_artifact_hash_binding",
        "claim_boundary_declared",
        "authority_scope_checked",
    ]
    assert custody["authority_assertion"]["authority_id"] == "operator_reviewer_v1"
    assert custody["postflight_decision"]["sha256"]
    assert final_packet["claim_boundaries"]["not_supported"]


def test_proof_spine_specimen_summary_is_legible_and_bounded(tmp_path: Path) -> None:
    run_proof_spine_specimen(output_dir=tmp_path)

    text = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert PROOF_SPINE_SENTENCE in text
    assert "What Is Not Proven" in text
    assert "semantic truth" in text
    assert "does not call a live external Attestation Engine verifier" in text
    assert "Orchestrators route tasks" in text


def test_proof_spine_specimen_rerun_is_deterministic(tmp_path: Path) -> None:
    out_a = tmp_path / "a"
    out_b = tmp_path / "b"
    summary_a = run_proof_spine_specimen(output_dir=out_a)
    summary_b = run_proof_spine_specimen(output_dir=out_b)

    assert summary_a["final_packet"]["sha256"] == summary_b["final_packet"]["sha256"]
    assert stable_dumps(_load(out_a / "final_packet.json")) == stable_dumps(_load(out_b / "final_packet.json"))


def test_proof_spine_specimen_bad_preflight_refuses_before_action(tmp_path: Path) -> None:
    run_proof_spine_specimen(output_dir=tmp_path, variant="bad_preflight")

    final_packet = _load(tmp_path / "final_packet.json")
    action_result = _load(tmp_path / "action_result.json")
    output_artifact = _load(tmp_path / "output_artifact.json")

    assert final_packet["decision"] == "deny"
    assert final_packet["reason_code"] == "FAIL_PREFLIGHT"
    assert action_result["status"] == "skipped"
    assert output_artifact["status"] == "not_created"


def test_proof_spine_specimen_tampered_output_refuses_after_verification(tmp_path: Path) -> None:
    run_proof_spine_specimen(output_dir=tmp_path, variant="tampered_output")

    final_packet = _load(tmp_path / "final_packet.json")
    verification = _load(tmp_path / "verification_result.json")

    assert verification["verified"] is False
    assert final_packet["decision"] == "deny"
    assert final_packet["reason_code"] == "FAIL_VERIFICATION"
    assert "proof_spine.output_hash_binding" in final_packet["refusal_state"]["reasons"]


def test_proof_spine_specimen_bad_authority_returns_authority_refusal(tmp_path: Path) -> None:
    run_proof_spine_specimen(output_dir=tmp_path, variant="bad_authority")

    final_packet = _load(tmp_path / "final_packet.json")
    postflight = _load(tmp_path / "postflight_decision.json")

    assert final_packet["decision"] == "deny"
    assert final_packet["reason_code"] == "FAIL_AUTHORITY_ASSERTION"
    assert "unknown_authority:unknown_reviewer_v1" in postflight["reasons"]


def test_tracked_proof_spine_specimen_is_fresh(tmp_path: Path) -> None:
    run_proof_spine_specimen(output_dir=tmp_path)
    tracked = (
        Path(__file__).resolve().parents[1]
        / "artifacts"
        / "proof_spine_specimens"
        / "minimum_agent_handoff_v1"
    )
    for generated_path in sorted(path for path in tmp_path.iterdir() if path.is_file()):
        assert generated_path.read_bytes() == (tracked / generated_path.name).read_bytes()


def test_cli_proof_spine_specimen_command_emits_summary_and_artifacts(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "glass-clerk",
            "proof-spine-specimen",
            "--output-dir",
            str(tmp_path),
        ],
    )

    rc = cli.main()
    out = capsys.readouterr().out.strip()
    payload = json.loads(out)

    assert rc == 0
    assert payload["scenario_id"] == "minimum_agent_handoff_v1"
    assert payload["decision"] == "allow"
    assert (tmp_path / "final_packet.json").exists()
