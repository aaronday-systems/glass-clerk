# Would this form start the command?

From the release root, with Glass Clerk installed in the active virtual environment:

```sh
python examples/vendor-onboarding/run.py
```

The exercise uses the installed CLI and fixed `/bin/sh` commands. It writes
only local examples, never a vendor record. Each run prints a fresh
`vendor-run-…/` directory and exits nonzero on an unexpected result.
Keep those files local: command records include the working directory.

[reference.json](reference.json) contains selected fields and queue rows from one run. Its keys are paths relative to the results directory. The script compares fresh output with those values. It omits machine-specific paths, timestamps and hashes from the comparison.

## Recover a receipt without repeating a write

From the results directory printed by the run, compare the two local queues:

```sh
cat retry/import.txt reconcile/import.txt
wc -l retry/import.txt reconcile/import.txt
```

Both commands enqueue the same sample supplier in separate directories.
The action creates a directory at the intended receipt path after the CLI
checks it. The resulting file error is real and deliberately triggered.
In each `error.json`, compare `action_wrapper_result.details.exit_code`
(the command exited 0) with the CLI's exit code of 1.

The retry caller runs the action a second time with a corrected report
path. The other caller checks the queue and saves the result returned in
the error. Verify that recovery used exactly the original result:

```sh
python - <<'PYTHON'
import json
from pathlib import Path
folder = Path("reconcile")
error = json.loads((folder / "error.json").read_text())
saved = json.loads((folder / "receipts/action.json").read_text())
if saved != error["action_wrapper_result"] or (folder / "import.txt").read_bytes() != b"TAX-GB-001\n":
    raise SystemExit("Check the queue and the receipt")
print("One entry, original receipt")
PYTHON
```

This comparison uses scripted callers and fresh, single-writer queues.
It doesn't guarantee exactly-once delivery to an external system.

## Inspect the form and command decisions

1. Compare `allowed.json` with `denied.json` and their `*-result.json` files.
   Only `GB` changes to `gb`. The latter fails the country format rule.
   `zz.json` passes with `ZZ`: two uppercase letters suffice.
2. Compare the [original rules](../../policy_packs/vendor_onboarding_b_global_v1.json)
   with the copy in `weakened/packs/`. Remove just the email format check
   and the [same cases](../../demo/control_cases_vendor_onboarding_b_global_v1.json)
   go from 15/15 to 13/15. In `weakened/controls.json`, search for
   `GLOBAL_DENY_BAD_EMAIL` (now allowed) and `GLOBAL_DENY_COMPOUND`
   (still denied, missing a reason). Both control runs exit zero; read
   `summary.control_status`.
3. Compare `shadow.json`, `action.json` and `gate.json` in these directories:

| Directory | Form | Command | Gate | `side_effect_authorized` |
|---|---|---|---|---|
| `allowed/` | allow | Appended one line to `marker.txt` | PASS (0) | true |
| `denied/` | deny | Blocked before execution; no marker | FAIL (7) | false |
| `inspect-only/` | deny | None requested | PASS (0) | false |

`mech-shadow` checks the form **before** running the exact allowlisted command.
`mech-gate` checks the resulting `bundle.json` **afterwards**. It can verify
a denial without granting permission. It does not run the command again.

The three `allowed/gate-*.json` files show what happens if the caller withholds
the separate action result, changes the bundle or trusts a different command:
each fails with exit 6. The two `refusal.json` files show why the copied rules
and an output aimed at an input file were rejected before execution.

For the original example using `echo` instead of a marker, see the
[worked example](../../artifacts/worked_examples/global_vendor_onboarding_minimum_v1/worked_example_summary.md).
