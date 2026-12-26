# Worked Example - Global Vendor Onboarding

## What this scenario is
- Global vendor onboarding sample using the repo's default Stage B base pack.
- This is a global-base-first deterministic compliance example, not a registry lookup or payment-rail settlement proof.

## Input payload
- Company: Harbor Station Supplies Ltd
- Country code: GB
- Tax ID: TAX-GB-001
- Billing email: ap@harbor-station.example
- Contact name: Mina Cole
- Payment terms: NET_30

## What Glass Clerk checked
- Required fields were present.
- No unknown fields were submitted under strict mode.
- `billing_email` matched the email format rule.
- `country_code` matched the ISO2 country format rule.
- `tax_id` remained declared input at the global base stage.
- The control-proof regression set still showed `false_allow=0` and `control_status=PASS`.
- The side-effect wrapper only executed because the MECH decision was `allow`, blocking mode was enabled, and the exact command policy matched.
- The bound MECH bundle tied together the envelope, selected policy identity, control proof, action execution, and verification result.

## Result
- Policy decision: allow
- MECH decision: allow
- Action wrapper status: succeeded
- MECH gate decision: PASS
- Verification gate: allow

## Why this is global-base first and not regional-only
- Implemented reality: the worked example is narrated from the global vendor-onboarding base contract while AU and US remain explicit regional overlays in the repository.
- Structural readiness: the same pack model, control-proof flow, and verification bridge can support more jurisdictions by adding explicit policy packs and control cases.
- Additional regional overlays are additive work, not a runtime rewrite.

## Limits of this example
- No sanctions screening, bank-account validation, or tax residency logic is performed.
- The side effect is a deterministic placeholder command (`echo create_vendor_record`), not a production vendor-system write.

## Artifact checklist
- Control proof: control_proof_report.json
- Pre-action result: mech_pre_action_result.json
- Decision receipt: decision_receipt.json
- Action wrapper result: action_wrapper_result.json
- Verification result: verification_result.json
- Bound bundle: mech_bound_bundle.json
- MECH gate summary: mech_gate_summary.json
