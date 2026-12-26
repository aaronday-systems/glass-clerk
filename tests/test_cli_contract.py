from __future__ import annotations

import pytest

from glass_clerk.cli import build_parser


@pytest.mark.parametrize("argv", [[], ["mech-gate"], ["mech-shadow"], ["packet-gate-adapter"],
    ["code-policy"], ["verification-contract-check", "--verification-json", "v.json"],
    ["validate", "--form-id", "form"], ["validate-pack", "--form-id", "form", "--fields", "{}"]])
def test_cli_requires_explicit_artifact_and_validation_inputs(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as error:
        build_parser().parse_args(argv)
    assert error.value.code == 2


def test_cli_execution_controls_default_to_no_action_no_raw_output_and_empty_allowlist() -> None:
    parser = build_parser()
    args = parser.parse_args(["mech-shadow", "--envelope-json", "envelope.json"])
    assert args.action_cmd == ""
    assert args.allowed_command == []
    assert args.unsafe_capture_output_text is False
    assert args.command_policy == "explicit"
    assert args.action_timeout_s == 15
    assert args.enforce_blocking is False
    assert args.require_control_proof_artifact is False
    args = parser.parse_args(["mech-shadow", "--envelope-json", "envelope.json", "--enforce-blocking",
        "--require-control-proof-artifact", "--command-policy", "deny_all", "--action-timeout-s", "2",
        "--allowed-command", "tool first", "--allowed-command", "tool second"])
    assert args.allowed_command == ["tool first", "tool second"]
    assert args.enforce_blocking is True
    assert args.require_control_proof_artifact is True
    assert args.command_policy == "deny_all"
    assert args.action_timeout_s == 2


@pytest.mark.parametrize(("command", "artifact_flag"), [("mech-gate", "--bundle-json"),
    ("packet-gate-adapter", "--artifact-json")])
def test_cli_gate_trust_inputs_are_explicit_and_repeatable(command: str, artifact_flag: str) -> None:
    parser = build_parser()
    args = parser.parse_args([command, artifact_flag, "artifact.json"])
    assert args.allowed_command == []
    assert args.trusted_envelope_json == ""
    assert args.trusted_action_result_json == ""
    args = parser.parse_args([command, artifact_flag, "artifact.json", "--allowed-command", "tool first",
        "--allowed-command", "tool second", "--trusted-envelope-json", "envelope.json",
        "--trusted-action-result-json", "action.json"])
    assert args.allowed_command == ["tool first", "tool second"]
    assert args.trusted_envelope_json == "envelope.json"
    assert args.trusted_action_result_json == "action.json"


def test_cli_validation_is_strict_unless_explicitly_disabled() -> None:
    parser = build_parser()
    argv = ["validate", "--form-id", "form", "--fields", "{}"]
    assert parser.parse_args(argv).strict is True
    assert parser.parse_args([*argv, "--no-strict"]).strict is False
    with pytest.raises(SystemExit):
        parser.parse_args([*argv, "--no-strict", "--strict"])
