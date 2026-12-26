from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from glass_clerk import cli


def test_cli_strict_empty_allowlist_returns_structured_deny(
    monkeypatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "glass-clerk",
            "validate",
            "--form-id",
            "security-audit-v1",
            "--fields",
            '{"required":"present","unexpected":"attacker-controlled"}',
            "--required",
            "required",
        ],
    )
    rc = cli.main()
    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert rc == 0
    assert result["decision"] == "deny"
    assert result["strict_mode"] is True
    assert result["allowed_fields"] == []
    assert result["reasons"] == [
        "unknown_field:required",
        "unknown_field:unexpected",
    ]


def test_cli_invalid_input_emits_deterministic_error_json(monkeypatch, capsys: pytest.CaptureFixture[str]) -> None:
    envelope = Path(__file__).resolve().parents[1] / "demo" / "mech_task_envelope_vendor_onboarding_b_global_v1.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "glass-clerk",
            "mech-shadow",
            "--envelope-json",
            str(envelope),
            "--action-cmd",
            "python3 -c 'print(1)'",
        ],
    )
    rc = cli.main()
    out = capsys.readouterr().out.strip()
    payload = json.loads(out)
    assert rc == cli.CLI_EXIT_INVALID_INPUT
    assert payload["mech_spec"] == "glass_clerk_cli_error_v1"
    assert payload["reason_code"] == "INVALID_INPUT"
    assert "action_command requires enforce_blocking=true" in payload["error_message"]
    assert out.startswith('{"error_message":')


def test_cli_internal_error_emits_deterministic_error_json(monkeypatch, capsys: pytest.CaptureFixture[str]) -> None:
    class _Args:
        @staticmethod
        def handler(_args: object) -> int:
            raise RuntimeError("boom")

    class _Parser:
        @staticmethod
        def parse_args() -> _Args:
            return _Args()

    monkeypatch.setattr(cli, "build_parser", lambda: _Parser())
    rc = cli.main()
    out = capsys.readouterr().out.strip()
    payload = json.loads(out)
    assert rc == cli.CLI_EXIT_INTERNAL_ERROR
    assert payload["mech_spec"] == "glass_clerk_cli_error_v1"
    assert payload["reason_code"] == "INTERNAL_ERROR"
    assert payload["error_type"] == "RuntimeError"
    assert payload["error_message"] == "boom"
    assert out.startswith('{"error_message":"boom"')


def test_cli_verification_contract_check_validates_supplied_schema(
    monkeypatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    verification = tmp_path / "verification.json"
    schema = tmp_path / "schema.json"
    verification.write_text(
        json.dumps(
            {
                "proof_tier": "evidence_bundle_integrity",
                "spec": "VerificationResult_v1",
                "supported_claims": [],
            },
            ensure_ascii=False,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    schema.write_text(
        json.dumps(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "additionalProperties": False,
                "properties": {
                    "proof_tier": {
                        "enum": ["unverified", "evidence_bundle_integrity"],
                        "type": "string",
                    },
                    "spec": {
                        "const": "VerificationResult_v1",
                        "type": "string",
                    },
                    "supported_claims": {
                        "items": {
                            "enum": ["execution_id_alignment"],
                            "type": "string",
                        },
                        "type": "array",
                    },
                },
                "required": ["spec", "proof_tier", "supported_claims"],
                "type": "object",
            },
            ensure_ascii=False,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "glass-clerk",
            "verification-contract-check",
            "--verification-json",
            str(verification),
            "--schema-json",
            str(schema),
        ],
    )
    rc = cli.main()
    out = capsys.readouterr().out.strip()
    payload = json.loads(out)
    assert rc == 0
    assert payload["reason_code"] == "PASS"
    assert payload["errors"] == []


def test_cli_verification_contract_check_uses_json_schema_pattern_search_semantics(
    monkeypatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    verification = tmp_path / "verification.json"
    schema = tmp_path / "schema.json"
    verification.write_text(
        json.dumps(
            {
                "schema_ref": "https://glass-clerk.local/schemas/VerificationResult_v1.json",
                "spec": "VerificationResult_v1",
            },
            ensure_ascii=False,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    schema.write_text(
        json.dumps(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "additionalProperties": False,
                "properties": {
                    "schema_ref": {
                        "pattern": "VerificationResult_v1",
                        "type": "string",
                    },
                    "spec": {
                        "const": "VerificationResult_v1",
                        "type": "string",
                    },
                },
                "required": ["spec", "schema_ref"],
                "type": "object",
            },
            ensure_ascii=False,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "glass-clerk",
            "verification-contract-check",
            "--verification-json",
            str(verification),
            "--schema-json",
            str(schema),
        ],
    )
    rc = cli.main()
    out = capsys.readouterr().out.strip()
    payload = json.loads(out)
    assert rc == 0
    assert payload["reason_code"] == "PASS"
    assert payload["errors"] == []


def test_cli_packet_gate_adapter_fails_ambiguous_pass_summary(
    monkeypatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "legacy_mech_gate_summary.json"
    artifact.write_text(
        json.dumps(
            {
                "bundle_path": "artifacts/mech_bound_bundle.json",
                "gate_decision": "PASS",
                "mech_spec": "glass_clerk_mech_gate_v2",
                "reason_code": "PASS",
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "glass-clerk",
            "packet-gate-adapter",
            "--artifact-json",
            str(artifact),
        ],
    )

    rc = cli.main()
    out = capsys.readouterr().out.strip()
    payload = json.loads(out)

    assert rc == cli.CLI_EXIT_INVALID_INPUT
    assert payload["mech_spec"] == "glass_clerk_cli_error_v1"
    assert payload["reason_code"] == "INVALID_INPUT"
    assert "summary fields mismatch" in payload["error_message"]


def test_cli_worked_example_command_emits_summary_and_artifacts(
    monkeypatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "glass-clerk",
            "worked-example-global-vendor-onboarding",
            "--output-dir",
            str(tmp_path),
        ],
    )
    rc = cli.main()
    out = capsys.readouterr().out.strip()
    payload = json.loads(out)
    assert rc == 0
    assert payload["scenario_id"] == "global_vendor_onboarding_minimum_v1"
    assert (tmp_path / "worked_example_summary.md").exists()


def test_repo_front_doors_print_help_via_subprocess(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root / "src")

    proc_module = subprocess.run(
        [sys.executable, "-m", "glass_clerk.cli", "-h"],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc_module.returncode == 0
    assert "mech-gate" in proc_module.stdout

    proc_bin = subprocess.run(
        [str(root / "bin" / "glass-clerk"), "-h"],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc_bin.returncode == 0
    assert "mech-shadow" in proc_bin.stdout
