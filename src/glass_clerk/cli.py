from __future__ import annotations

import argparse
import json
import shlex
import tempfile
from pathlib import Path
from typing import Any

from .code_policy import scan_no_new_injection_surface, write_code_policy_report
from .control_proof import default_control_cases_path as packaged_control_cases_path, run_control_proof
from .core import Policy, decision_hash, validate_form
from .mech_integration import (
    ActionReportingError, load_task_envelope, run_shadow_mech_flow, shadow_resource_paths, write_json,
)
from .mech_gate import run_mech_gate
from .output_paths import validate_output_paths
from .packet_gate_adapter import attach_adapter_result_to_receipt, build_packet_gate_adapter_result, gate_bundle_path
from .policy_packs import default_packs_dir, list_packs, load_pack, policy_pack_paths, validate_with_pack
from .proof_spine_specimen import (
    run_proof_spine_specimen,
)
from .schema_validation import validate_json_schema
from .strict_json import canonical_dumps, load_object, loads, pretty_dumps
from .terminal import run_terminal
from .worked_example import (
    default_control_cases_file,
    default_worked_example_envelope,
    run_worked_example_global_vendor_onboarding,
)

CLI_ERROR_SPEC = "glass_clerk_cli_error_v1"
CLI_EXIT_INTERNAL_ERROR = 1
CLI_EXIT_INVALID_INPUT = 2


def _split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


def _parse_fields(raw: str) -> dict[str, Any]:
    if raw.startswith("@"):
        path = Path(raw[1:])
        content = path.read_text(encoding="utf-8")
    else:
        content = raw

    data = loads(content)
    if not isinstance(data, dict):
        raise ValueError("fields must be a JSON object")
    return data


def _parse_command_prefixes(values: list[str] | None) -> list[list[str]]:
    out: list[list[str]] = []
    for raw in values or []:
        parts = shlex.split(str(raw))
        if not parts:
            raise ValueError("allowed command prefix cannot be empty")
        out.append(parts)
    return out


def _print_cli_error(*, reason_code: str, error: Exception, **details: Any) -> None:
    payload = {
        "error_message": str(error),
        "error_type": type(error).__name__,
        "mech_spec": CLI_ERROR_SPEC,
        "reason_code": reason_code,
        **details,
    }
    print(canonical_dumps(payload))


def _render_json(value: Any, *, pretty: bool) -> str:
    return pretty_dumps(value) if pretty else canonical_dumps(value)


def _load_json_object(path: Path, *, label: str) -> dict[str, Any]:
    try:
        data = load_object(path, label=label)
    except OSError as exc:
        raise ValueError(f"{label} JSON not readable: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} JSON is invalid: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} JSON root must be an object")
    return data


def _validate_json_schema(value: Any, schema: dict[str, Any], *, path: str = "$") -> list[str]:
    if path != "$":
        raise ValueError("schema validation must start at the JSON root")
    return validate_json_schema(value, schema)


def _cmd_validate(args: argparse.Namespace) -> int:
    fields = _parse_fields(args.fields)
    policy = Policy.from_inputs(
        required_fields=_split_csv(args.required),
        allowed_fields=_split_csv(args.allowed),
        strict_mode=args.strict,
    )

    result = validate_form(args.form_id, fields, policy)
    out = {
        "result": result,
        "result_hash": decision_hash(result),
    }

    print(_render_json(out, pretty=args.pretty))
    return 0


def _cmd_terminal(args: argparse.Namespace) -> int:
    fields: dict[str, Any] | None = None
    if args.fields:
        fields = _parse_fields(args.fields)
    return run_terminal(
        form_id=args.form_id,
        required_fields=_split_csv(args.required),
        allowed_fields=_split_csv(args.allowed),
        strict_mode=args.strict,
        fields=fields,
        packs_dir=Path(args.packs_dir) if args.packs_dir else default_packs_dir(),
        active_pack_id=args.pack,
    )


def _cmd_list_packs(args: argparse.Namespace) -> int:
    packs = list_packs(Path(args.packs_dir) if args.packs_dir else default_packs_dir())
    out = [
        {
            "pack_id": p.pack_id,
            "workflow": p.workflow,
            "stage": p.stage,
            "strict_mode": p.strict_mode,
            "required_fields": list(p.required_fields),
            "allowed_fields": list(p.allowed_fields),
            "description": p.description,
        }
        for p in packs
    ]
    print(_render_json(out, pretty=args.pretty))
    return 0


def _cmd_validate_pack(args: argparse.Namespace) -> int:
    fields = _parse_fields(args.fields)
    packs_dir = Path(args.packs_dir) if args.packs_dir else default_packs_dir()
    pack = load_pack(args.pack, packs_dir)
    out = validate_with_pack(form_id=args.form_id, fields=fields, pack=pack)
    print(_render_json(out, pretty=args.pretty))
    return 0


def _cmd_control_proof(args: argparse.Namespace) -> int:
    packs_dir = Path(args.packs_dir) if args.packs_dir else default_packs_dir()
    report = run_control_proof(
        cases_file=Path(args.cases_file),
        packs_dir=packs_dir,
        output_json=Path(args.output_json) if args.output_json else None,
        output_md=Path(args.output_md) if args.output_md else None,
        output_kpi_json=Path(args.output_kpi_json) if args.output_kpi_json else None,
    )
    print(_render_json(report["summary"], pretty=args.pretty))
    return 0


def _cmd_mech_gate(args: argparse.Namespace) -> int:
    exit_code, summary_json = run_mech_gate(
        bundle_path=Path(args.bundle_json),
        trusted_allowed_commands=_parse_command_prefixes(args.allowed_command),
        trusted_envelope_path=Path(args.trusted_envelope_json) if args.trusted_envelope_json else None,
        trusted_action_result_path=(
            Path(args.trusted_action_result_json) if args.trusted_action_result_json else None
        ),
    )
    print(summary_json)
    return int(exit_code)


def _cmd_mech_shadow(args: argparse.Namespace) -> int:
    packs_dir = Path(args.packs_dir) if args.packs_dir else default_packs_dir()
    allowed_commands = _parse_command_prefixes(args.allowed_command)
    # Check all requested destinations before a command can have effects. This
    # does not reserve disk space or prevent later I/O failures.
    outputs = {
        "action_wrapper_result": args.output_action_wrapper_json,
        "pre_action_result": args.output_pre_action_json,
        "verification_result": args.output_verification_json,
        "bound_bundle": args.output_bound_bundle_json,
    }
    envelope_path = Path(args.envelope_json)
    report_path = Path(args.control_proof_report_json) if args.control_proof_report_json else None
    cases_path = Path(args.control_cases_file) if args.control_cases_file else None
    destinations = [Path(raw) for raw in outputs.values() if raw]
    inputs = [envelope_path, report_path]
    if destinations:
        envelope = load_task_envelope(envelope_path)
        inputs.extend(shadow_resource_paths(
            pack_id=envelope["pack_id"], packs_dir=packs_dir, control_cases_path=cases_path,
            action_command=args.action_cmd,
        ))
        validate_output_paths(destinations, inputs=inputs)
    for path in destinations:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                if not path.is_file():
                    raise ValueError(f"output destination is not a file: {path}")
                with path.open("r+b"):
                    pass
            with tempfile.TemporaryFile(dir=path.parent) as probe:
                probe.write(b"\n")
                probe.flush()
        except (OSError, ValueError) as exc:
            raise ValueError(f"output unavailable before execution: {path}: {exc}") from exc
    try:
        out = run_shadow_mech_flow(
            envelope_path=envelope_path,
            packs_dir=packs_dir,
            action_command=args.action_cmd,
            action_timeout_s=int(args.action_timeout_s),
            enforce_blocking=bool(args.enforce_blocking),
            command_policy_id=str(args.command_policy),
            allowed_command_prefixes=allowed_commands,
            require_control_proof_artifact=bool(args.require_control_proof_artifact),
            control_proof_report_path=report_path,
            control_cases_path=cases_path,
            unsafe_capture_output_text=bool(args.unsafe_capture_output_text),
        )
    except ActionReportingError as exc:
        # Keep the completed result recoverable even if evidence construction
        # failed. Failure to save it must not hide the original execution state.
        if outputs["action_wrapper_result"] and exc.action_wrapper_result is not None:
            try:
                validate_output_paths(destinations, inputs=inputs, when="before reporting")
                write_json(Path(outputs["action_wrapper_result"]), exc.action_wrapper_result)
            except Exception:
                pass  # The same result is included in the structured CLI error.
        raise
    try:
        # A command can create a link at a previously unused destination.
        if args.action_cmd:
            validate_output_paths(destinations, inputs=inputs, when="before reporting")
        # Persist the action outcome before derived artifacts.
        for key, raw_path in outputs.items():
            if raw_path:
                write_json(Path(raw_path), out[key])
        summary = {
            "action_error_code": out["action_wrapper_result"]["details"].get("error_code"),
            "action_exit_code": out["action_wrapper_result"]["details"].get("exit_code"),
            "action_wrapper_status": out["action_wrapper_result"]["status"],
            "decision": out["decision_receipt"]["decision"],
            "decision_receipt_spec": out["decision_receipt"]["spec"],
            "gate": out["verification_result"]["gate"],
            "mech_decision": out["pre_action_result"]["mech_decision"],
            "spec": "glass_clerk_mech_shadow_summary_v2",
            "task_id": out["pre_action_result"]["task_id"],
            "verified": out["verification_result"]["verified"],
        }
        print(_render_json(summary, pretty=args.pretty))
        action_requested = out["action_wrapper_result"]["details"].get("requested") is True
        action_failed = action_requested and out["action_wrapper_result"]["status"] != "succeeded"
        return CLI_EXIT_INVALID_INPUT if action_failed or out["verification_result"]["verified"] is not True else 0
    except Exception as exc:
        raise ActionReportingError(
            exc, phase="artifact_reporting", action_wrapper_result=out["action_wrapper_result"],
        ) from exc


def _cmd_packet_gate_adapter(args: argparse.Namespace) -> int:
    artifact_path = Path(args.artifact_json)
    envelope = Path(args.trusted_envelope_json) if args.trusted_envelope_json else None
    action = Path(args.trusted_action_result_json) if args.trusted_action_result_json else None
    receipt = Path(args.receipt_json) if args.receipt_json else None
    if receipt and not args.output_receipt_json:
        raise ValueError("--output-receipt-json is required with --receipt-json")
    adapter_result = build_packet_gate_adapter_result(
        artifact_path=artifact_path,
        trusted_allowed_commands=_parse_command_prefixes(args.allowed_command),
        trusted_envelope_path=envelope,
        trusted_action_result_path=action,
    )
    inputs = [artifact_path, envelope, action, receipt]
    if (args.output_json or receipt) and adapter_result["status"] == "pass" and envelope:
        # A passing adapter replayed the gate against these additional files.
        inputs.append(gate_bundle_path(artifact_path, load_object(artifact_path)))
        inputs.append(packaged_control_cases_path(load_task_envelope(envelope)["pack_id"]))
        inputs.extend(policy_pack_paths())
    validate_output_paths(
        [Path(args.output_json) if args.output_json else None, Path(args.output_receipt_json) if receipt else None],
        inputs=inputs,
    )
    if args.output_json:
        write_json(Path(args.output_json), adapter_result)
    if receipt:
        attach_adapter_result_to_receipt(
            receipt_path=receipt,
            adapter_result=adapter_result,
            output_path=Path(args.output_receipt_json),
            artifact_path=artifact_path,
        )

    print(_render_json(adapter_result, pretty=args.pretty))
    return 0 if adapter_result["status"] != "error" else CLI_EXIT_INVALID_INPUT


def _cmd_code_policy(args: argparse.Namespace) -> int:
    paths = [Path(value) for value in args.path]
    validate_output_paths(
        [Path(raw) for raw in (args.output_json, args.output_adapter_json) if raw], inputs=paths,
    )
    report = scan_no_new_injection_surface(paths=paths, root=Path(args.root) if args.root else None)
    if args.output_json:
        write_code_policy_report(Path(args.output_json), report)
    if args.output_adapter_json:
        if not args.output_json:
            raise ValueError("--output-json is required with --output-adapter-json")
        adapter_result = build_packet_gate_adapter_result(artifact_path=Path(args.output_json))
        write_json(Path(args.output_adapter_json), adapter_result)

    print(_render_json(report, pretty=args.pretty))
    return 0 if report["decision"] == "allow" else CLI_EXIT_INVALID_INPUT


def _cmd_verification_contract_check(args: argparse.Namespace) -> int:
    verification = _load_json_object(Path(args.verification_json), label="verification")
    schema = _load_json_object(Path(args.schema_json), label="schema")
    errors = _validate_json_schema(verification, schema)
    payload = {
        "errors": errors,
        "mech_spec": "glass_clerk_verification_contract_check_v1",
        "reason_code": "PASS" if not errors else "FAIL",
        "schema_json": str(Path(args.schema_json)),
        "verification_json": str(Path(args.verification_json)),
    }
    print(canonical_dumps(payload))
    return 0 if not errors else CLI_EXIT_INVALID_INPUT


def _cmd_worked_example_global_vendor_onboarding(args: argparse.Namespace) -> int:
    summary = run_worked_example_global_vendor_onboarding(
        output_dir=Path(args.output_dir),
        envelope_path=Path(args.envelope_json) if args.envelope_json else None,
        cases_file=Path(args.cases_file) if args.cases_file else None,
        packs_dir=Path(args.packs_dir) if args.packs_dir else None,
    )
    print(_render_json(summary, pretty=args.pretty))
    return 0


def _cmd_proof_spine_specimen(args: argparse.Namespace) -> int:
    summary = run_proof_spine_specimen(output_dir=Path(args.output_dir))
    print(_render_json(summary, pretty=args.pretty))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="glass-clerk")
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate", help="validate a form payload")
    validate.add_argument("--form-id", required=True)
    validate.add_argument("--fields", required=True, help="JSON object or @path/to/file.json")
    validate.add_argument("--required", default="", help="comma-separated required field names")
    validate.add_argument("--allowed", default="", help="comma-separated allowed field names")
    strict = validate.add_mutually_exclusive_group()
    strict.add_argument("--strict", action="store_true", default=True)
    strict.add_argument("--no-strict", action="store_false", dest="strict")
    validate.add_argument("--pretty", action="store_true")
    validate.set_defaults(handler=_cmd_validate)

    terminal = sub.add_parser("terminal", help="launch dedicated interactive terminal")
    terminal.add_argument("--form-id", default="vendor-onboarding-v1")
    terminal.add_argument("--fields", default="", help="JSON object or @path/to/file.json")
    terminal.add_argument("--required", default="company_name,tax_id,country_code,billing_email")
    terminal.add_argument("--allowed", default="company_name,tax_id,country_code,billing_email,contact_name,payment_terms")
    terminal.add_argument("--pack", default="", help="policy pack id to auto-load at startup (defaults to preferred global/base pack)")
    terminal.add_argument("--packs-dir", default="", help="directory containing policy pack JSON files")
    strict = terminal.add_mutually_exclusive_group()
    strict.add_argument("--strict", action="store_true", default=True)
    strict.add_argument("--no-strict", action="store_false", dest="strict")
    terminal.set_defaults(handler=_cmd_terminal)

    list_pack = sub.add_parser("list-packs", help="list available policy packs")
    list_pack.add_argument("--packs-dir", default="", help="directory containing policy pack JSON files")
    list_pack.add_argument("--pretty", action="store_true")
    list_pack.set_defaults(handler=_cmd_list_packs)

    validate_pack = sub.add_parser("validate-pack", help="validate form payload using a named policy pack")
    validate_pack.add_argument("--pack", required=True, help="policy pack id")
    validate_pack.add_argument("--form-id", required=True)
    validate_pack.add_argument("--fields", required=True, help="JSON object or @path/to/file.json")
    validate_pack.add_argument("--packs-dir", default="", help="directory containing policy pack JSON files")
    validate_pack.add_argument("--pretty", action="store_true")
    validate_pack.set_defaults(handler=_cmd_validate_pack)

    control_proof = sub.add_parser("control-proof", help="run deterministic control proof and emit KPI artifacts")
    control_proof.add_argument(
        "--cases-file",
        default=str(packaged_control_cases_path("vendor_onboarding_b_global_v1")),
        help="path to control proof case JSON",
    )
    control_proof.add_argument("--packs-dir", default="", help="directory containing policy pack JSON files")
    control_proof.add_argument(
        "--output-json",
        default="",
        help="optional path to write full report JSON",
    )
    control_proof.add_argument(
        "--output-md",
        default="",
        help="optional path to write one-page markdown proof",
    )
    control_proof.add_argument(
        "--output-kpi-json",
        default="",
        help="optional path to write KPI summary JSON",
    )
    control_proof.add_argument("--pretty", action="store_true")
    control_proof.set_defaults(handler=_cmd_control_proof)

    mech_gate = sub.add_parser("mech-gate", help="run deterministic MECH gate checks against bound bundle JSON")
    mech_gate.add_argument(
        "--bundle-json",
        required=True,
        help="path to bound MECH bundle JSON artifact",
    )
    mech_gate.add_argument(
        "--allowed-command",
        action="append",
        default=[],
        help="repeatable gate-owned exact argv allowlist; required to authorize a requested command",
    )
    mech_gate.add_argument(
        "--trusted-envelope-json",
        default="",
        help="gate-owned task envelope; required to authorize a requested command",
    )
    mech_gate.add_argument(
        "--trusted-action-result-json",
        default="",
        help="gate-owned complete action-wrapper result; required to authorize a requested command",
    )
    mech_gate.set_defaults(handler=_cmd_mech_gate)

    mech_shadow = sub.add_parser(
        "mech-shadow",
        help="run MECH pre-action evaluation + action-wrapper flow + bound bundle emission",
    )
    mech_shadow.add_argument("--envelope-json", required=True, help="path to task envelope JSON")
    mech_shadow.add_argument("--packs-dir", default="", help="directory containing policy pack JSON files")
    mech_shadow.add_argument("--action-cmd", default="", help="optional action command string for wrapper execution")
    mech_shadow.add_argument("--action-timeout-s", default=15, type=int, help="action wrapper timeout in seconds")
    mech_shadow.add_argument("--enforce-blocking", action="store_true", help="required for any action execution; blocks unless MECH decision is allow")
    mech_shadow.add_argument(
        "--command-policy",
        default="explicit",
        choices=["explicit", "deny_all"],
        help="command policy profile for enforced execution",
    )
    mech_shadow.add_argument(
        "--allowed-command",
        action="append",
        default=[],
        help="repeatable exact argv allowlist rule parsed with shlex",
    )
    mech_shadow.add_argument(
        "--require-control-proof-artifact",
        action="store_true",
        help="require --control-proof-report-json; disables recompute fallback",
    )
    mech_shadow.add_argument(
        "--control-proof-report-json",
        default="",
        help="existing control-proof report JSON (required for any --action-cmd and when --require-control-proof-artifact is set)",
    )
    mech_shadow.add_argument(
        "--control-cases-file",
        default="",
        help="control-case file; inferred from envelope pack_id when omitted",
    )
    mech_shadow.add_argument(
        "--unsafe-capture-output-text",
        action="store_true",
        help="persist raw stdout/stderr in the action wrapper result; default is hash-only output evidence",
    )
    mech_shadow.add_argument(
        "--output-pre-action-json",
        default="",
        help="optional path to write pre-action result JSON",
    )
    mech_shadow.add_argument(
        "--output-action-wrapper-json",
        default="",
        help="optional path to write the complete action-wrapper result for later gate verification",
    )
    mech_shadow.add_argument(
        "--output-verification-json",
        default="",
        help="optional path to write verification bridge JSON",
    )
    mech_shadow.add_argument(
        "--output-bound-bundle-json",
        default="",
        help="optional path to write bound bundle JSON",
    )
    mech_shadow.add_argument("--pretty", action="store_true")
    mech_shadow.set_defaults(handler=_cmd_mech_shadow)

    packet_gate_adapter = sub.add_parser(
        "packet-gate-adapter",
        help="emit a packet-gate adapter result from a Glass Clerk MECH artifact",
    )
    packet_gate_adapter.add_argument(
        "--artifact-json",
        required=True,
        help="path to a mech-shadow pre-action result or mech-gate summary JSON",
    )
    packet_gate_adapter.add_argument(
        "--allowed-command",
        action="append",
        default=[],
        help="repeatable gate-owned exact argv allowlist used to reproduce an authority pass",
    )
    packet_gate_adapter.add_argument(
        "--trusted-envelope-json",
        default="",
        help="gate-owned task envelope used to reproduce an authority pass",
    )
    packet_gate_adapter.add_argument(
        "--trusted-action-result-json",
        default="",
        help="gate-owned complete action-wrapper result used to reproduce an authority pass",
    )
    packet_gate_adapter.add_argument("--output-json", default="", help="optional path to write adapter result JSON")
    packet_gate_adapter.add_argument(
        "--receipt-json",
        default="",
        help="optional antigravity-testbench receipt JSON to attach this adapter result to",
    )
    packet_gate_adapter.add_argument(
        "--output-receipt-json",
        default="",
        help="path to write receipt JSON when --receipt-json is supplied",
    )
    packet_gate_adapter.add_argument("--pretty", action="store_true")
    packet_gate_adapter.set_defaults(handler=_cmd_packet_gate_adapter)

    code_policy = sub.add_parser(
        "code-policy",
        help="scan proposed changed files for table-stakes code authority holds",
    )
    code_policy.add_argument(
        "--policy",
        default="no_new_injection_surface.v1",
        choices=["no_new_injection_surface.v1"],
        help="code policy to evaluate",
    )
    code_policy.add_argument("--path", action="append", required=True, help="file to scan; repeat for multiple files")
    code_policy.add_argument("--root", default="", help="root used to render relative file paths")
    code_policy.add_argument("--output-json", default="", help="optional path to write the code-policy report")
    code_policy.add_argument(
        "--output-adapter-json",
        default="",
        help="optional path to write a packet-gate adapter result; requires --output-json",
    )
    code_policy.add_argument("--pretty", action="store_true")
    code_policy.set_defaults(handler=_cmd_code_policy)

    verification_contract = sub.add_parser(
        "verification-contract-check",
        help="validate a verification result JSON artifact against a supplied schema JSON",
    )
    verification_contract.add_argument("--verification-json", required=True, help="path to VerificationResult JSON")
    verification_contract.add_argument("--schema-json", required=True, help="path to VerificationResult schema JSON")
    verification_contract.set_defaults(handler=_cmd_verification_contract_check)

    worked_example = sub.add_parser(
        "worked-example-global-vendor-onboarding",
        help="generate a complete global vendor onboarding worked example artifact set",
    )
    worked_example.add_argument(
        "--output-dir",
        required=True,
        help="directory to write worked example artifacts",
    )
    worked_example.add_argument(
        "--envelope-json",
        default=str(default_worked_example_envelope()),
        help="path to worked example input envelope JSON",
    )
    worked_example.add_argument(
        "--cases-file",
        default=str(default_control_cases_file()),
        help="path to control-proof cases JSON",
    )
    worked_example.add_argument("--packs-dir", default="", help="directory containing policy pack JSON files")
    worked_example.add_argument("--pretty", action="store_true")
    worked_example.set_defaults(handler=_cmd_worked_example_global_vendor_onboarding)

    proof_spine = sub.add_parser(
        "proof-spine-specimen",
        help="generate a minimum Proof Spine chain-of-custody specimen",
    )
    proof_spine.add_argument(
        "--output-dir",
        required=True,
        help="directory to write Proof Spine specimen artifacts",
    )
    proof_spine.add_argument("--pretty", action="store_true")
    proof_spine.set_defaults(handler=_cmd_proof_spine_specimen)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.handler(args))
    except ActionReportingError as exc:
        _print_cli_error(
            reason_code="ACTION_REPORTING_FAILED", error=exc,
            phase=exc.phase,
            execution_started=exc.execution_started,
            action_outcome=(exc.action_wrapper_result["status"] if exc.action_wrapper_result is not None else "unknown"),
            action_wrapper_result=exc.action_wrapper_result,
            recovery=(
                "Do not rerun the action to repair reporting. Recover the result below or reconcile the effect first."
                if exc.execution_started else "Execution did not start. Repair reporting before retrying."
            ),
        )
        return CLI_EXIT_INTERNAL_ERROR
    except ValueError as exc:
        _print_cli_error(reason_code="INVALID_INPUT", error=exc)
        return CLI_EXIT_INVALID_INPUT
    except Exception as exc:
        _print_cli_error(reason_code="INTERNAL_ERROR", error=exc)
        return CLI_EXIT_INTERNAL_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
