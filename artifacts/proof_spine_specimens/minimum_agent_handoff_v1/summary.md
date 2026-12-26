# Proof Spine Specimen - Minimum Agent Handoff

Proof Spine is chain of custody for AI-agent work: every result carries evidence, claim limits, approvals, and refusals.

## What Happened
- A typed instruction was checked before work.
- A deterministic handler produced one bounded result artifact.
- The result was bound by hash into a VerificationResult_v1 bridge.
- A scoped authority assertion accepted the exact output hash.
- Glass Clerk made the postflight handoff decision.

## Decision
- Final decision: allow
- Reason code: PASS
- Refused: False
- Final packet hash: abe2fdb1e453f33680eabe2704e849abd7fe019fb5c64192f80c1b5b4f7dd09e

## Evidence
- Instruction hash: 9bce3fa99f54883b31a6d5624f42d7cf5bf0e2663e68a41a84fd4fe00100f998
- Output artifact hash: bee39f9ec78f529eee1b91df7fff5aa0e7401a1b47e7e176ddaf67cd99ce7ea3
- Verification result: True / allow
- Authority: operator_reviewer_v1 for agent_result_handoff / postflight_acceptance

## What Can Be Claimed
- The instruction, output artifact, verification result, authority assertion, and postflight decision were preserved with stable hashes.
- The handoff decision is reproducible from local deterministic inputs.
- Refusal is represented as an explicit state, not an exception.

## What Is Not Proven
- This does not prove semantic truth of the agent output.
- This does not prove global non-bypassability.
- This does not call a live external Attestation Engine verifier.
- This does not prove business correctness.

## Not Orchestration
- Orchestrators route tasks.
- Proof Spine decides whether a machine-made result can be passed on with evidence, claim limits, authority, and refusal state.
