from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, Mapping

from .ae_intake import evaluate_authority_assertion_postflight
from .core import Policy, validate_form
from .mech_integration import write_json
from .strict_json import clone, sha256_hex
from .verification import build_verification_result

PROOF_SPINE_SPECIMEN_SPEC = "proof_spine.specimen.v1"
SCENARIO_ID = "minimum_agent_handoff_v1"
DEFAULT_FIXTURE_TIME_UTC = "2026-06-10T08:30:00Z"
PROOF_SPINE_SENTENCE = (
    "Proof Spine is chain of custody for AI-agent work: every result carries "
    "evidence, claim limits, approvals, and refusals."
)

SpecimenVariant = Literal["allow", "bad_preflight", "tampered_output", "bad_authority"]

_CLAIMS_SUPPORTED = [
    "instruction_hash_binding",
    "output_artifact_hash_binding",
    "claim_boundary_declared",
    "authority_scope_checked",
]
_CLAIMS_NOT_SUPPORTED = [
    "semantic_truth_of_agent_output",
    "global_non_bypassability",
    "live_external_attestation_engine_verification",
    "business_correctness",
]


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def default_proof_spine_specimen_output_dir() -> Path:
    return _repo_root() / "artifacts" / "proof_spine_specimens" / SCENARIO_ID


def _payload_sha256(payload: Any) -> str:
    return sha256_hex(payload)


def _clone_json(value: Any) -> Any:
    return clone(value)


def _artifact_ref(path: Path, *, out_dir: Path) -> str:
    return path.relative_to(out_dir).as_posix()


def _instruction(*, issued_at_utc: str) -> dict[str, Any]:
    return {
        "spec": "proof_spine.instruction.v1",
        "instruction_id": "instr_minimum_agent_handoff_001",
        "issued_at_utc": issued_at_utc,
        "operator": "proof_spine_specimen",
        "task": "produce_bounded_agent_result",
        "required_output": {
            "artifact_type": "agent_result_card",
            "required_fields": ["summary", "status", "next_action", "claim_limits"],
        },
        "handoff_scope": "agent_result_handoff",
        "authority_required": "operator_reviewer_v1",
    }


def _preflight_decision(*, instruction: Mapping[str, Any]) -> dict[str, Any]:
    policy = Policy.from_inputs(
        required_fields=[
            "spec",
            "instruction_id",
            "issued_at_utc",
            "operator",
            "task",
            "required_output",
            "handoff_scope",
            "authority_required",
        ],
        allowed_fields=[
            "spec",
            "instruction_id",
            "issued_at_utc",
            "operator",
            "task",
            "required_output",
            "handoff_scope",
            "authority_required",
        ],
        strict_mode=True,
    )
    result = validate_form("proof-spine-instruction-v1", instruction, policy)
    return {
        "spec": "proof_spine.preflight_decision.v1",
        "gate": "preflight",
        "decision": result["decision"],
        "reason_code": "PASS" if result["decision"] == "allow" else "FAIL_PREFLIGHT",
        "reasons": list(result["reasons"]),
        "instruction_sha256": _payload_sha256(instruction),
        "glass_clerk_result": result,
    }


def _output_artifact(*, issued_at_utc: str) -> dict[str, Any]:
    return {
        "spec": "proof_spine.agent_result_card.v1",
        "artifact_id": "agent_result_card_001",
        "created_at_utc": issued_at_utc,
        "summary": "Prepared a bounded agent result for handoff.",
        "status": "ready_for_handoff",
        "next_action": "postflight_review",
        "claim_limits": {
            "supported": list(_CLAIMS_SUPPORTED),
            "not_supported": list(_CLAIMS_NOT_SUPPORTED),
        },
    }


def _skipped_output_artifact(*, reason_code: str) -> dict[str, Any]:
    return {
        "spec": "proof_spine.agent_result_card.v1",
        "artifact_id": "agent_result_card_001",
        "status": "not_created",
        "reason_code": reason_code,
        "claim_limits": {
            "supported": [],
            "not_supported": list(_CLAIMS_NOT_SUPPORTED),
        },
    }


def _action_result(
    *,
    preflight: Mapping[str, Any],
    instruction_sha256: str,
    output_artifact_sha256: str,
) -> dict[str, Any]:
    if preflight["decision"] != "allow":
        return {
            "spec": "proof_spine.action_result.v1",
            "action_id": "action_minimum_agent_handoff_001",
            "handler": "deterministic_specimen_handler.v1",
            "status": "skipped",
            "reason_code": str(preflight["reason_code"]),
            "input_instruction_sha256": instruction_sha256,
            "output_artifact_sha256": "",
        }
    return {
        "spec": "proof_spine.action_result.v1",
        "action_id": "action_minimum_agent_handoff_001",
        "handler": "deterministic_specimen_handler.v1",
        "status": "completed",
        "reason_code": "PASS",
        "input_instruction_sha256": instruction_sha256,
        "output_artifact_sha256": output_artifact_sha256,
    }


def _verification_result(
    *,
    instruction_sha256: str,
    action_result: Mapping[str, Any],
    output_artifact_sha256: str,
) -> dict[str, Any]:
    action_status = str(action_result.get("status") or "")
    declared_output_sha256 = str(action_result.get("output_artifact_sha256") or "")
    checks = [
        {
            "id": "proof_spine.action_completed",
            "ok": action_status == "completed",
            "detail": f"observed action status={action_status}",
        },
        {
            "id": "proof_spine.output_hash_binding",
            "ok": bool(declared_output_sha256) and declared_output_sha256 == output_artifact_sha256,
            "detail": "declared output hash must equal the observed output hash",
        },
        {
            "id": "proof_spine.output_observed",
            "ok": bool(output_artifact_sha256),
            "detail": "an observed output artifact hash is required",
        },
    ]
    errors = [
        {
            "code": str(check["id"]),
            "path": "/checks/" + str(index),
            "message": f"{check['id']} failed",
        }
        for index, check in enumerate(checks)
        if not bool(check["ok"])
    ]
    verified = not errors
    evidence_root = {
        "action_result_sha256": _payload_sha256(action_result),
        "declared_output_artifact_sha256": declared_output_sha256,
        "instruction_sha256": instruction_sha256,
        "observed_output_artifact_sha256": output_artifact_sha256,
    }
    bundle = {
        "checks": checks,
        "evidence_root_sha256": _payload_sha256(evidence_root),
        "spec": "proof_spine.specimen_evidence_bundle.v1",
    }
    return build_verification_result(
        verified=verified,
        checks=checks,
        errors=errors,
        execution_id="exec-proof-spine-specimen-001",
        evidence_root_sha256=bundle["evidence_root_sha256"],
        bundle_sha256=_payload_sha256(bundle),
        payment_leaf_sha256=(),
    )


def _authority_policy() -> dict[str, Any]:
    return {
        "spec": "authority_assertion_policy.v1",
        "authorities": {
            "operator_reviewer_v1": {
                "scopes": ["agent_result_handoff"],
                "purposes": ["postflight_acceptance"],
                "assertions": ["approved_for_handoff"],
                "revoked_assertion_ids": [],
            }
        },
    }


def _authority_assertion(
    *,
    issued_at_utc: str,
    subject_hash: str,
    variant: SpecimenVariant,
) -> dict[str, Any]:
    authority_id = "unknown_reviewer_v1" if variant == "bad_authority" else "operator_reviewer_v1"
    return {
        "spec": "authority_assertion.v1",
        "assertion_id": "auth_minimum_agent_handoff_001",
        "authority_id": authority_id,
        "subject_hash": f"sha256:{subject_hash}",
        "scope": "agent_result_handoff",
        "purpose": "postflight_acceptance",
        "assertion": "approved_for_handoff",
        "issued_at": issued_at_utc,
        "expires_at": "2026-09-01T00:00:00Z",
        "revocation_id": None,
    }


def _postflight_decision(
    *,
    preflight: Mapping[str, Any],
    verification: Mapping[str, Any],
    authority_assertion: Mapping[str, Any],
    authority_policy: Mapping[str, Any],
    subject_hash: str,
    checked_at_utc: str,
) -> dict[str, Any]:
    if preflight["decision"] != "allow":
        return {
            "spec": "proof_spine.postflight_decision.v1",
            "gate": "postflight",
            "decision": "deny",
            "reason_code": "FAIL_PREFLIGHT",
            "reasons": list(preflight.get("reasons", [])),
            "authority_decision": None,
        }
    if not bool(verification.get("verified")):
        reasons = [str(error.get("code")) for error in verification.get("errors", []) if isinstance(error, Mapping)]
        return {
            "spec": "proof_spine.postflight_decision.v1",
            "gate": "postflight",
            "decision": "deny",
            "reason_code": "FAIL_VERIFICATION",
            "reasons": reasons,
            "authority_decision": None,
        }

    authority_decision = evaluate_authority_assertion_postflight(
        authority_assertion=authority_assertion,
        authority_policy=authority_policy,
        subject_hash=f"sha256:{subject_hash}",
        checked_at_utc=checked_at_utc,
        ae_verified=True,
    )
    return {
        "spec": "proof_spine.postflight_decision.v1",
        "gate": "postflight",
        "decision": authority_decision["decision"],
        "reason_code": authority_decision["reason_code"],
        "reasons": list(authority_decision["reasons"]),
        "authority_decision": authority_decision,
    }


def _final_packet(
    *,
    variant: SpecimenVariant,
    paths: Mapping[str, str],
    instruction_sha256: str,
    preflight_sha256: str,
    action_result_sha256: str,
    output_artifact_sha256: str,
    verification_sha256: str,
    authority_assertion_sha256: str,
    authority_policy_sha256: str,
    postflight_sha256: str,
    verification: Mapping[str, Any],
    authority_assertion: Mapping[str, Any],
    postflight: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "spec": "proof_spine.final_packet.v1",
        "scenario_id": SCENARIO_ID,
        "variant": variant,
        "sentence": PROOF_SPINE_SENTENCE,
        "decision": postflight["decision"],
        "reason_code": postflight["reason_code"],
        "refusal_state": {
            "refused": postflight["decision"] != "allow",
            "reasons": list(postflight.get("reasons", [])),
        },
        "chain_of_custody": {
            "instruction": {"path": paths["instruction"], "sha256": instruction_sha256},
            "preflight_decision": {"path": paths["preflight"], "sha256": preflight_sha256},
            "action_result": {"path": paths["action_result"], "sha256": action_result_sha256},
            "output_artifact": {"path": paths["output_artifact"], "sha256": output_artifact_sha256},
            "verification_result": {
                "path": paths["verification"],
                "sha256": verification_sha256,
                "verified": bool(verification.get("verified")),
                "gate": str(verification.get("gate") or ""),
                "validator_spec": str(verification.get("validator_spec") or ""),
            },
            "authority_assertion": {
                "path": paths["authority_assertion"],
                "sha256": authority_assertion_sha256,
                "authority_id": str(authority_assertion.get("authority_id") or ""),
                "scope": str(authority_assertion.get("scope") or ""),
                "purpose": str(authority_assertion.get("purpose") or ""),
                "assertion": str(authority_assertion.get("assertion") or ""),
                "authority_policy_sha256": authority_policy_sha256,
            },
            "postflight_decision": {"path": paths["postflight"], "sha256": postflight_sha256},
        },
        "claim_boundaries": {
            "supported": list(_CLAIMS_SUPPORTED),
            "not_supported": list(_CLAIMS_NOT_SUPPORTED),
        },
        "not_orchestration": (
            "Orchestrators route tasks; Proof Spine decides whether a machine-made "
            "result can be passed on with evidence and refusal state."
        ),
    }


def _summary_markdown(*, final_packet: Mapping[str, Any], final_packet_sha256: str) -> str:
    custody = final_packet["chain_of_custody"]
    verification = custody["verification_result"]
    authority = custody["authority_assertion"]
    refusal = final_packet["refusal_state"]
    lines = [
        "# Proof Spine Specimen - Minimum Agent Handoff",
        "",
        PROOF_SPINE_SENTENCE,
        "",
        "## What Happened",
        "- A typed instruction was checked before work.",
        "- A deterministic handler produced one bounded result artifact.",
        "- The result was bound by hash into a VerificationResult_v1 bridge.",
        "- A scoped authority assertion accepted the exact output hash.",
        "- Glass Clerk made the postflight handoff decision.",
        "",
        "## Decision",
        f"- Final decision: {final_packet['decision']}",
        f"- Reason code: {final_packet['reason_code']}",
        f"- Refused: {refusal['refused']}",
        f"- Final packet hash: {final_packet_sha256}",
        "",
        "## Evidence",
        f"- Instruction hash: {custody['instruction']['sha256']}",
        f"- Output artifact hash: {custody['output_artifact']['sha256']}",
        f"- Verification result: {verification['verified']} / {verification['gate']}",
        f"- Authority: {authority['authority_id']} for {authority['scope']} / {authority['purpose']}",
        "",
        "## What Can Be Claimed",
        "- The instruction, output artifact, verification result, authority assertion, and postflight decision were preserved with stable hashes.",
        "- The handoff decision is reproducible from local deterministic inputs.",
        "- Refusal is represented as an explicit state, not an exception.",
        "",
        "## What Is Not Proven",
        "- This does not prove semantic truth of the agent output.",
        "- This does not prove global non-bypassability.",
        "- This does not call a live external Attestation Engine verifier.",
        "- This does not prove business correctness.",
        "",
        "## Not Orchestration",
        "- Orchestrators route tasks.",
        "- Proof Spine decides whether a machine-made result can be passed on with evidence, claim limits, authority, and refusal state.",
        "",
    ]
    return "\n".join(lines)


def run_proof_spine_specimen(
    *,
    output_dir: Path,
    fixture_time_utc: str = DEFAULT_FIXTURE_TIME_UTC,
    variant: SpecimenVariant = "allow",
) -> dict[str, Any]:
    if variant not in {"allow", "bad_preflight", "tampered_output", "bad_authority"}:
        raise ValueError("variant must be one of: allow, bad_preflight, tampered_output, bad_authority")

    out_dir = output_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    instruction = _instruction(issued_at_utc=fixture_time_utc)
    if variant == "bad_preflight":
        instruction.pop("required_output")
    instruction_sha256 = _payload_sha256(instruction)
    preflight = _preflight_decision(instruction=instruction)

    if preflight["decision"] == "allow":
        output_artifact = _output_artifact(issued_at_utc=fixture_time_utc)
        produced_output_sha256 = _payload_sha256(output_artifact)
    else:
        output_artifact = _skipped_output_artifact(reason_code=str(preflight["reason_code"]))
        produced_output_sha256 = ""

    action_result = _action_result(
        preflight=preflight,
        instruction_sha256=instruction_sha256,
        output_artifact_sha256=produced_output_sha256,
    )

    if variant == "tampered_output":
        output_artifact = _clone_json(output_artifact)
        output_artifact["summary"] = "Tampered after the handler completed."
    observed_output_sha256 = _payload_sha256(output_artifact)

    verification = _verification_result(
        instruction_sha256=instruction_sha256,
        action_result=action_result,
        output_artifact_sha256=observed_output_sha256,
    )
    authority_policy = _authority_policy()
    authority_assertion = _authority_assertion(
        issued_at_utc=fixture_time_utc,
        subject_hash=observed_output_sha256,
        variant=variant,
    )
    postflight = _postflight_decision(
        preflight=preflight,
        verification=verification,
        authority_assertion=authority_assertion,
        authority_policy=authority_policy,
        subject_hash=observed_output_sha256,
        checked_at_utc=fixture_time_utc,
    )

    paths = {
        "instruction": "instruction.json",
        "preflight": "preflight_decision.json",
        "action_result": "action_result.json",
        "output_artifact": "output_artifact.json",
        "verification": "verification_result.json",
        "authority_assertion": "authority_assertion.json",
        "postflight": "postflight_decision.json",
        "final_packet": "final_packet.json",
        "summary": "summary.md",
    }

    artifacts: dict[str, Mapping[str, Any]] = {
        paths["instruction"]: instruction,
        paths["preflight"]: preflight,
        paths["action_result"]: action_result,
        paths["output_artifact"]: output_artifact,
        paths["verification"]: verification,
        paths["authority_assertion"]: authority_assertion,
        paths["postflight"]: postflight,
    }
    for name, payload in artifacts.items():
        write_json(out_dir / name, payload)

    final_packet = _final_packet(
        variant=variant,
        paths=paths,
        instruction_sha256=instruction_sha256,
        preflight_sha256=_payload_sha256(preflight),
        action_result_sha256=_payload_sha256(action_result),
        output_artifact_sha256=observed_output_sha256,
        verification_sha256=_payload_sha256(verification),
        authority_assertion_sha256=_payload_sha256(authority_assertion),
        authority_policy_sha256=_payload_sha256(authority_policy),
        postflight_sha256=_payload_sha256(postflight),
        verification=verification,
        authority_assertion=authority_assertion,
        postflight=postflight,
    )
    final_packet_sha256 = _payload_sha256(final_packet)
    write_json(out_dir / paths["final_packet"], final_packet)
    (out_dir / paths["summary"]).write_text(
        _summary_markdown(final_packet=final_packet, final_packet_sha256=final_packet_sha256),
        encoding="utf-8",
    )

    summary = {
        "spec": PROOF_SPINE_SPECIMEN_SPEC,
        "scenario_id": SCENARIO_ID,
        "variant": variant,
        "decision": final_packet["decision"],
        "reason_code": final_packet["reason_code"],
        "final_packet": {
            "path": _artifact_ref(out_dir / paths["final_packet"], out_dir=out_dir),
            "sha256": final_packet_sha256,
        },
        "summary": {
            "path": _artifact_ref(out_dir / paths["summary"], out_dir=out_dir),
        },
        "artifacts_dir": ".",
    }
    return summary
