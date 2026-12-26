# Why Glass Clerk checks the rules as well as the form

## 12 February 2026 · A decision a reviewer can repeat

If a supplier's form is turned back, someone can correct it. If an invalid form passes, the mistake may already be in the vendor system before anyone looks. That was the design assumption, not a measured cost comparison.

The original policy pack roadmap records Aaron Day's priorities under “Inputs You Chose”:

> - Q1 (costlier failure): **A** false allow is worse than false deny.
> - Q3 (promise order): **C auditability**, then **B throughput**, then **A risk reduction**.

The same document puts human review before automation and calls for depth in one internal workflow. It *recommends* vendor onboarding. The first implementation actually used it: a [field list](policy_packs/vendor_onboarding_a_v1.json), then [Australian](policy_packs/vendor_onboarding_b_au_v1.json) and [US](policy_packs/vendor_onboarding_b_v1.json) format and value checks. Cross-field dependencies and deeper jurisdictional rules, stages C and D, stayed on paper.

The first version had a terminal, a browser form and a [control runner](src/glass_clerk/control_proof.py). The rules lived outside the validator. A reviewer could read them and repeat the decision without asking a model to judge the submission. That separation also made it possible to break the policy without breaking the code. So each control form specified both the answer and the reasons expected.

## 13 February–30 March · From checking a form to stopping a command

On 13 February the controls became a build check. Work also began on a separate question: should a program act on this particular form? A valid form could still need approval. The [action code](src/glass_clerk/mech_integration.py) added a decision before execution. At first, unless the caller supplied `--enforce-blocking`, even a denied command could run. On 3 March the command check began matching exact arguments by default. An explicit wildcard could still permit a range of commands.

The first worked example, on 23 March, paired the Australian rules with a local command so readers could trace the decision without writing to a vendor database. On 30 March the [global pack](policy_packs/vendor_onboarding_b_global_v1.json) became the default, including in the [worked example](artifacts/worked_examples/global_vendor_onboarding_minimum_v1/worked_example_summary.md). It requires a tax ID but takes its value as declared. The regional rules remain separate choices.

## 10 April–26 July · Who supplied the evidence?

A passing summary could be made to agree with itself without showing that the approved request was the one executed. On 10 April Glass Clerk dropped wildcard commands and required blocking for actions. The [gate](src/glass_clerk/mech_gate.py) began checking a bundle containing the request, policy, control results, decision and execution evidence together. With Aaron’s approval, the 31 May reduction retired older contract checks and experiments rather than maintaining parallel versions of the gate.

The same problem came up when passing work between programs. June and July brought a [local handoff example](artifacts/proof_spine_specimens/minimum_agent_handoff_v1/summary.md), a [workspace preflight adapter](src/glass_clerk/antigravity.py) and a [packet adapter](src/glass_clerk/packet_gate_adapter.py). The packet adapter was built to feed an existing evaluator without changing it. In 0.1.1 the adapter returns `hold` for a verified refusal, even though the gate reports `PASS`. The handoff example simulates both parties in one process.

A July review found four authority defects despite 131 passing tests. For example, the bundle could supply the list of commands it claimed were permitted. The 26 July changes made the caller supply the original request, action result and allowed command independently for an action. The [regression tests](tests/test_authority_boundary_regressions.py) also reject a rewritten denial with newly calculated hashes. These checks assume the caller controls the trusted inputs.

## 21 October–12 December · What if the reply is lost?

The [offline checkout](src/glass_clerk/fake_checkout.py) joined the use of a one-time allowance and a synthetic debit in one SQLite transaction. The [tests](tests/test_fake_checkout.py) interrupt a purchase before and after commit and inspect the saved state. That works because both changes belong to one local database overseen by a trusted host.

A general command has no such guarantee. It may have succeeded even if the report never arrived. Version 0.1.1 saves the action result before derived reports, [distinguishes known from unknown outcomes](tests/test_execution_reporting.py) and [rejects overlapping report and input paths](tests/test_output_collisions.py). It also marks old results after edits in the [terminal](tests/test_result_freshness.py) and [browser](web/app-state.test.js).

## 17–22 December · Why file delivery stopped

The delivery experiment gave a generator a draft to write and left the destination under a separate process's control. Approval covered the proposed bytes, the destination and what was already there. An attempt record let the controller check the destination after a lost reply. By 21 December the delivery component had its own build, 0.2.0rc3, without the form engine.

In an inventory export trial, unrestricted Python overwrote a disposable file through an old path. An ordinary restricted workspace blocked that write. The corrected generator wrote a draft, an independent comparison checked it and the owner moved it into place. That met the immediate need. No demonstrated user needed the extra controls enough to justify a standalone dependency.

Aaron froze Glass Clerk on 22 December. The recorded reason concerns file delivery. The record doesn't give a separate verdict on the original form checker.

## 25–26 December · Reproducing the decisions

The [vendor exercise](examples/vendor-onboarding/README.md) shows how a missing rule changes a decision and how a refusal stops a local write. The [cabinet comparison](examples/cabinet/README.md) came **after** the freeze. With new geometry and deliberately staged mistakes, a sandbox and two comparisons left the same final files as the delivery component in all four cases. Its [design log](examples/cabinet/DESIGN_LOG.md) explains what the retained proposal and attempt record add.

This source selection uses the 12 December 0.1.1 code with a neutral synthetic checkout account (`sample-demo`). It regenerates reference examples, omits two tests requiring other repositories and keeps the later delivery wheel within the cabinet example. Two test files now quote Python paths containing spaces. Development remains frozen.

On 26 December Aaron extended the cabinet example’s original permission to download, inspect and run to the entire release.

The [vendor exercise](examples/vendor-onboarding/README.md) now also runs two scripted callers against a real file error. The exercise is new; the distinction between a failed report and a completed action was already in 0.1.1.

## 27 December · MIT archive

Aaron replaced the earlier terms with the [MIT License](LICENSE) for [every file in this archive](IP_OWNERSHIP_NOTICE.md). The [package metadata](pyproject.toml) now identifies the author and licence. The [cabinet example](examples/cabinet/DESIGN_LOG.md) keeps the original delivery wheel so the comparison still runs against the same build. The licence changed; the engine and its [tests](tests/) did not. Development remains frozen.

The [vendor example](examples/vendor-onboarding/run.py) checks its saved files against [results from a local run](examples/vendor-onboarding/reference.json). The [separate checkout test](tests/test_fake_checkout.py#L196-L211) interrupts a real process on either side of the SQLite commit. Only the checkout has a transaction tying the request to its effect.
