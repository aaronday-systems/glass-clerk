# Glass Clerk

Glass Clerk checks a form against written rules before submission. It returns `allow` or `deny` and names each problem it finds. It began with supplier forms in February 2026. The assumption was that sending a good form back costs less than letting a bad record into the vendor system.

**Maintenance and support:** I’m releasing this software as it stands. I’m not committing to maintain it, fix bugs, provide updates or offer support.

## What Glass Clerk is not

**An `allow` means the form met the written rules, not that the facts are true or the transaction makes sense.** For example, `ZZ` passes a country rule that asks only for two uppercase letters.

- Glass Clerk is not a general-purpose sandbox. A gate can report `PASS` because it verified a refusal. That is not permission to run a command.
- It does not prevent duplicate actions. A command can succeed even when saving its receipt fails. Check the destination before retrying.
- The separate file delivery example checks that the approved bytes reached the chosen path. It cannot tell whether the contents are correct or guarantee that the file stays unchanged. It relies on a trusted controller and operating system and cannot stop an agent that has another way to write there.

## From forms to commands

On 13 February the project grew from checking forms to controlling the commands that act on them. By December that raised a question for agents: **The tool exited with an error, but the vendor is already in the import queue. Should you retry?**

A nonzero exit code from a tool doesn’t mean the command it ran had no effect. In the [runnable example](examples/vendor-onboarding/README.md), retrying adds the same vendor twice. Glass Clerk reports the command outcome separately from the error that prevented it from saving the receipt. The second scripted caller checks the queue and recovers the receipt without repeating the command.

**Archived · Glass Clerk 0.1.1 · [MIT License](LICENSE)**

Aaron Day [froze development on 22 December 2026](HISTORY.md). A restricted workspace, an independent comparison and a separate move met the immediate file delivery need. The freeze record gives no separate verdict on the form checker.

## Run the vendor example

Start in the extracted directory with Python 3.11+ and `/bin/sh`. Work outside other Git repositories. Saved records can include local paths and the surrounding commit.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install . pytest
python examples/vendor-onboarding/run.py
```

Each run creates a fresh `vendor-run-…/` directory and checks its output against [the recorded results](examples/vendor-onboarding/reference.json). All writes are local. No vendor system or model account is involved.

### What should an agent do with exit code 1?

The command creates a directory called `receipts` and appends the supplier ID to `import.txt`. Glass Clerk then tries to save the receipt as a **file** named `receipts`. The receipt write fails. The command exited 0, but Glass Clerk exits 1. Both callers get the same three fields in `error.json`:

```json
{
  "reason_code": "ACTION_REPORTING_FAILED",
  "execution_started": true,
  "action_outcome": "succeeded"
}
```

| Caller | After correcting the receipt path | Rows in the import queue |
| --- | --- | ---: |
| `retry/` | Runs the command again | 2 |
| `reconcile/` | Checks the queue and saves the captured result | 1 |

Compare the two `import.txt` files yourself. Both callers use Glass Clerk. It tells the caller what happened; it doesn't prevent a second call. If the [outcome is unknown](tests/test_execution_reporting.py), check the destination before deciding whether another attempt is safe.

### What if the process dies before it can return a result?

The vendor example still has the command result. The [macOS checkout test](tests/test_fake_checkout.py#L196-L211) forces the process to exit just before or just after a SQLite commit, then retries the same request. Before retry, the database contains zero or one simulated debit. After retry, it contains exactly one in both cases. The database records the request and debit together. An ordinary file append has no such guarantee.

### Does a passing check mean permission to act?

No. In a separate check, the command writes `create_vendor_record` to a local marker file. Compare the last two rows: the same form is denied both times. When no command was requested, `PASS` means the refusal was recorded correctly.

| Country on the same form | Command | Gate | `side_effect_authorized` |
| --- | --- | --- | --- |
| `GB` · allow | Appended one line to `marker.txt` | PASS | true |
| `gb` · deny | Blocked before writing | FAIL | false |
| `gb` · deny | None requested | PASS | false |

`ZZ` also passes the form check. The rule only asks for two uppercase letters. Glass Clerk doesn't check whether the company exists or the tax ID is genuine.

[`mech-shadow`](src/glass_clerk/mech_integration.py) checks the form, rules, control results and exact command before running it. The caller declares risk and approval requirements. A valid form can still require approval. The command list isn't a sandbox.

[`mech-gate`](src/glass_clerk/mech_gate.py) then recomputes the decision. A record can't establish its own authority by hashing itself. For an action, the caller independently supplies the original request, action result and exact allowed command. Withhold the result, alter the record or supply a different command and each check returns `FAIL_BINDING`. Require `side_effect_authorized: true` for that invocation. It doesn't authorize a repeat or prove an external change.

### Who checks the rules?

A reviewer can repeat the decision against [forms with known answers](demo/control_cases_vendor_onboarding_b_global_v1.json). The example removes just the email format check from a copy of the [vendor rules](policy_packs/vendor_onboarding_b_global_v1.json). **15/15 cases pass before the change, 13/15 afterwards.** One bad address gets through. Another form is still denied, but the reasons no longer mention the address. These are regression cases, not a real-world error rate. Both `control-proof` runs exit zero. Read `summary.control_status` in `controls.json`.

## Tests and other examples

```sh
# Portable Python tests
python -m pytest -q -o pythonpath= -m "not macos and not owner_contract"
# macOS host only
python -m pytest -q -o pythonpath= -m macos
# Browser tests with Node 22
node --test web/app.test.js web/app-state.test.js
```

- **CLI:** `glass-clerk --help`, `glass-clerk terminal`, [original worked example](artifacts/worked_examples/global_vendor_onboarding_minimum_v1/worked_example_summary.md).
- **Browser:** run `python -m http.server 8000 --bind 127.0.0.1` from the root and open `http://127.0.0.1:8000/web/`. In manual strict mode with an empty allowed list, the browser skips the unknown-field check while Python rejects every field. The supplied packs avoid this case.
- **Offline checkout:** on macOS with Seatbelt, `python -m glass_clerk.fake_checkout demo` tests a one-use allowance and a simulated debit in one SQLite transaction.

## File delivery example

In the [cabinet comparison](examples/cabinet/README.md) on macOS, a sandbox and two file checks left the same final files as the separate 0.2.0rc3 delivery wheel in all four cases. The comparison came after the freeze.

## Licence

Copyright (c) 2026 [Aaron Day](https://github.com/aaronday-dev). The [MIT License](LICENSE) covers the [entire release](IP_OWNERSHIP_NOTICE.md), including the tests, documentation, examples, CAD files and bundled 0.2.0rc3 wheel and its contents.
