from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Any, Mapping

from .control_proof import default_control_cases_path, run_control_proof
from .mech_gate import run_mech_gate
from .mech_integration import run_shadow_mech_flow, shadow_resource_paths, write_json
from .output_paths import validate_output_paths
from .strict_json import clone, load_object, loads, sha256_hex

WORKED_EXAMPLE_SPEC = "glass_clerk_worked_example_global_vendor_onboarding_v1"
SCENARIO_ID = "global_vendor_onboarding_minimum_v1"


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def default_worked_example_output_dir() -> Path:
    return _repo_root() / "artifacts" / "worked_examples" / SCENARIO_ID


def default_worked_example_envelope() -> Path:
    return Path(
        str(
            resources.files("glass_clerk").joinpath(
                "resources",
                "examples",
                "mech_task_envelope_vendor_onboarding_b_global_v1_worked_example.json",
            )
        )
    )


def default_control_cases_file() -> Path:
    return default_control_cases_path("vendor_onboarding_b_global_v1")


def _canonical_hash(value: Any) -> str:
    return sha256_hex(value)


def _bound_bundle_hash(bundle: Mapping[str, Any]) -> str:
    canonical = clone(bundle)
    if isinstance(canonical, dict):
        canonical.pop("bundle_sha256", None)
    if not isinstance(canonical, dict):
        raise ValueError("bound bundle must be an object")
    return _canonical_hash(canonical)


def _control_proof_canonical_hash(report: Mapping[str, Any]) -> str:
    canonical = clone(report)
    if isinstance(canonical, dict):
        summary = canonical.get("summary")
        if isinstance(summary, dict):
            summary.pop("evaluated_at_utc", None)
    return _canonical_hash(canonical)


def _artifact_ref(path: Path, *, out_dir: Path) -> str:
    return path.relative_to(out_dir).as_posix()


def _portable_bound_bundle(
    *,
    bound_bundle: Mapping[str, Any],
) -> dict[str, Any]:
    portable = clone(bound_bundle)
    portable["bundle_sha256"] = _bound_bundle_hash(portable)
    return portable


def _summary_markdown(
    *,
    envelope: Mapping[str, Any],
    summary: Mapping[str, Any],
) -> str:
    control_proof = summary["control_proof"]
    pre_action = summary["pre_action"]
    action_wrapper = summary["action_wrapper"]
    gate = summary["mech_gate"]
    verification = summary["verification"]
    fields = envelope["fields"]
    lines = [
        "# Worked Example - Global Vendor Onboarding",
        "",
        "## What this scenario is",
        "- Global vendor onboarding sample using the repo's default Stage B base pack.",
        "- This is a global-base-first deterministic compliance example, not a registry lookup or payment-rail settlement proof.",
        "",
        "## Input payload",
        f"- Company: {fields['company_name']}",
        f"- Country code: {fields['country_code']}",
        f"- Tax ID: {fields['tax_id']}",
        f"- Billing email: {fields['billing_email']}",
        f"- Contact name: {fields.get('contact_name', '')}",
        f"- Payment terms: {fields.get('payment_terms', '')}",
        "",
        "## What Glass Clerk checked",
        "- Required fields were present.",
        "- No unknown fields were submitted under strict mode.",
        "- `billing_email` matched the email format rule.",
        "- `country_code` matched the ISO2 country format rule.",
        "- `tax_id` remained declared input at the global base stage.",
        "- The control-proof regression set still showed `false_allow=0` and `control_status=PASS`.",
        "- The side-effect wrapper only executed because the MECH decision was `allow`, blocking mode was enabled, and the exact command policy matched.",
        "- The bound MECH bundle tied together the envelope, selected policy identity, control proof, action execution, and verification result.",
        "",
        "## Result",
        f"- Policy decision: {pre_action['policy_decision']}",
        f"- MECH decision: {pre_action['mech_decision']}",
        f"- Action wrapper status: {action_wrapper['status']}",
        f"- MECH gate decision: {gate['gate_decision']}",
        f"- Verification gate: {verification['gate']}",
        "",
        "## Why this is global-base first and not regional-only",
        "- Implemented reality: the worked example is narrated from the global vendor-onboarding base contract while AU and US remain explicit regional overlays in the repository.",
        "- Structural readiness: the same pack model, control-proof flow, and verification bridge can support more jurisdictions by adding explicit policy packs and control cases.",
        "- Additional regional overlays are additive work, not a runtime rewrite.",
        "",
        "## Limits of this example",
        "- No sanctions screening, bank-account validation, or tax residency logic is performed.",
        "- The side effect is a deterministic placeholder command (`echo create_vendor_record`), not a production vendor-system write.",
        "",
        "## Artifact checklist",
        f"- Control proof: {control_proof['path']}",
        f"- Pre-action result: {pre_action['path']}",
        f"- Decision receipt: {summary['decision_receipt']['path']}",
        f"- Action wrapper result: {action_wrapper['path']}",
        f"- Verification result: {verification['path']}",
        f"- Bound bundle: {summary['bound_bundle']['path']}",
        f"- MECH gate summary: {gate['path']}",
        "",
    ]
    return "\n".join(lines)


def run_worked_example_global_vendor_onboarding(
    *,
    output_dir: Path,
    envelope_path: Path | None = None,
    cases_file: Path | None = None,
    packs_dir: Path | None = None,
) -> dict[str, Any]:
    out_dir = output_dir

    source_envelope_path = envelope_path or default_worked_example_envelope()
    source_cases_file = cases_file or default_control_cases_file()

    envelope = load_object(source_envelope_path, label="worked example envelope")

    envelope_output = out_dir / "input_envelope.json"
    control_proof_json = out_dir / "control_proof_report.json"
    control_proof_md = out_dir / "control_proof_report.md"
    control_proof_kpi = out_dir / "kpi_dashboard.json"
    pre_action_json = out_dir / "mech_pre_action_result.json"
    decision_receipt_json = out_dir / "decision_receipt.json"
    action_wrapper_json = out_dir / "action_wrapper_result.json"
    verification_json = out_dir / "verification_result.json"
    bound_bundle_json = out_dir / "mech_bound_bundle.json"
    mech_gate_json = out_dir / "mech_gate_summary.json"
    summary_json = out_dir / "worked_example_summary.json"
    summary_md = out_dir / "worked_example_summary.md"

    command = "echo create_vendor_record"
    validate_output_paths(
        [envelope_output, control_proof_json, control_proof_md, control_proof_kpi,
         pre_action_json, decision_receipt_json, action_wrapper_json, verification_json,
         bound_bundle_json, mech_gate_json, summary_json, summary_md],
        inputs=[source_envelope_path, source_cases_file, *shadow_resource_paths(
            pack_id=envelope.get("pack_id"), packs_dir=packs_dir, control_cases_path=None,
            action_command=command,
        )],
    )
    write_json(envelope_output, envelope)

    control_proof_report = run_control_proof(
        cases_file=source_cases_file,
        packs_dir=packs_dir,
        output_json=control_proof_json,
        output_md=control_proof_md,
        output_kpi_json=control_proof_kpi,
    )

    shadow = run_shadow_mech_flow(
        envelope_path=envelope_output,
        packs_dir=packs_dir,
        action_command=command,
        action_timeout_s=5,
        enforce_blocking=True,
        command_policy_id="explicit",
        allowed_command_prefixes=[["echo", "create_vendor_record"]],
        require_control_proof_artifact=True,
        control_proof_report_path=control_proof_json,
        execution_cwd=Path("/"),
    )

    control_proof_ref = _artifact_ref(control_proof_json, out_dir=out_dir)
    pre_action_ref = _artifact_ref(pre_action_json, out_dir=out_dir)
    decision_receipt_ref = _artifact_ref(decision_receipt_json, out_dir=out_dir)
    action_wrapper_ref = _artifact_ref(action_wrapper_json, out_dir=out_dir)
    verification_ref = _artifact_ref(verification_json, out_dir=out_dir)
    bound_bundle_ref = _artifact_ref(bound_bundle_json, out_dir=out_dir)
    mech_gate_ref = _artifact_ref(mech_gate_json, out_dir=out_dir)
    envelope_ref = _artifact_ref(envelope_output, out_dir=out_dir)

    portable_bound_bundle = _portable_bound_bundle(
        bound_bundle=shadow["bound_bundle"],
    )
    portable_verification = clone(shadow["verification_result"])

    write_json(pre_action_json, shadow["pre_action_result"])
    write_json(decision_receipt_json, shadow["decision_receipt"])
    write_json(action_wrapper_json, shadow["action_wrapper_result"])
    write_json(verification_json, portable_verification)
    write_json(bound_bundle_json, portable_bound_bundle)

    gate_exit_code, gate_summary_json = run_mech_gate(
        bundle_path=bound_bundle_json,
        trusted_allowed_commands=[["echo", "create_vendor_record"]],
        trusted_envelope_path=envelope_output,
        trusted_action_result_path=action_wrapper_json,
    )
    gate_summary = loads(gate_summary_json)
    if not isinstance(gate_summary, dict):
        raise ValueError("gate summary must be an object")
    if gate_exit_code != 0 or gate_summary.get("side_effect_authorized") is not True:
        raise ValueError(
            "worked example MECH gate did not authorize its requested action: "
            f"exit_code={gate_exit_code} reason_code={gate_summary.get('reason_code')}"
        )
    gate_summary_portable = dict(gate_summary)
    gate_summary_portable["bundle_path"] = bound_bundle_ref
    write_json(mech_gate_json, gate_summary_portable)

    summary = {
        "artifacts_dir": ".",
        "control_proof": {
            "cases_total": control_proof_report["summary"]["cases_total"],
            "control_proof_sha256": _control_proof_canonical_hash(control_proof_report),
            "control_status": control_proof_report["summary"]["control_status"],
            "false_allow": control_proof_report["summary"]["false_allow"],
            "false_deny": control_proof_report["summary"]["false_deny"],
            "path": control_proof_ref,
        },
        "decision_receipt": {
            "decision": shadow["decision_receipt"]["decision"],
            "output_hash": shadow["decision_receipt"]["output_hash"],
            "path": decision_receipt_ref,
            "policy_artifact_hash": shadow["decision_receipt"]["policy_artifact_hash"],
            "policy_validation_hash": shadow["decision_receipt"]["policy_validation_hash"],
        },
        "input_envelope": {
            "envelope_sha256": shadow["bound_bundle"]["envelope"]["sha256"],
            "path": envelope_ref,
        },
        "limits": [
            "No live registry or sanctions lookup is implemented.",
            "No bank-account verification is implemented.",
            "The side effect is a deterministic placeholder command, not a production vendor write.",
        ],
        "mech_gate": {
            "exit_code": gate_exit_code,
            "gate_decision": gate_summary_portable["gate_decision"],
            "path": mech_gate_ref,
            "reason_code": gate_summary_portable["reason_code"],
        },
        "pre_action": {
            "mech_decision": shadow["pre_action_result"]["mech_decision"],
            "path": pre_action_ref,
            "policy_artifact_hash": shadow["pre_action_result"]["policy_artifact_hash"],
            "policy_decision": shadow["pre_action_result"]["policy_decision"],
            "policy_pack_version": shadow["pre_action_result"]["policy_pack_version"],
            "policy_validation_hash": shadow["pre_action_result"]["policy_validation_hash"],
            "reason_codes": list(shadow["pre_action_result"]["reason_codes"]),
        },
        "scenario_id": SCENARIO_ID,
        "scenario_title": "Minimum realistic global vendor onboarding",
        "spec": WORKED_EXAMPLE_SPEC,
        "global_posture": {
            "base_scope": "global",
            "regional_overlays": ["AU", "US"],
            "statement": "The worked example is framed from the global base contract; AU and US remain explicit regional overlays in the repo's sample pack set.",
        },
        "verification": {
            "bundle_sha256": portable_verification["bundle_sha256"],
            "gate": shadow["verification_result"]["gate"],
            "path": verification_ref,
            "validator_spec": shadow["verification_result"]["validator_spec"],
            "verified": shadow["verification_result"]["verified"],
        },
        "action_wrapper": {
            "command": list(shadow["action_wrapper_result"]["details"]["command"]),
            "command_policy_id": shadow["action_wrapper_result"]["command_policy"]["policy_id"],
            "command_policy_hash": shadow["action_wrapper_result"]["command_policy"]["policy_hash"],
            "path": action_wrapper_ref,
            "resolved_executable_path": shadow["action_wrapper_result"]["details"]["resolved_executable_path"],
            "status": shadow["action_wrapper_result"]["status"],
        },
        "bound_bundle": {
            "bundle_sha256": portable_bound_bundle["bundle_sha256"],
            "path": bound_bundle_ref,
            "verification_gate": shadow["verification_result"]["gate"],
        },
    }
    write_json(summary_json, summary)
    summary_md.write_text(_summary_markdown(envelope=envelope, summary=summary), encoding="utf-8")
    return summary
