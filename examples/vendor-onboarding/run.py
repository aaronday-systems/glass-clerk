"""Run the installed Glass Clerk CLI against the release's vendor form and rules."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PACK = "vendor_onboarding_b_global_v1"
CASES = ROOT / "demo" / f"control_cases_{PACK}.json"
COMMAND = "/bin/sh -c 'echo create_vendor_record >> marker.txt'"  # fixed, never from form data


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def check(ok, message):
    if not ok:
        raise SystemExit(f"Unexpected result: {message}")


def cli(folder, output, *args, exit_code=0):
    proc = subprocess.run([sys.executable, "-I", "-m", "glass_clerk.cli", *args],
                          cwd=folder, stdout=subprocess.PIPE, text=True)
    data = json.loads(proc.stdout)
    if output:
        save(folder / output, data)
    check(proc.returncode == exit_code, f"{args[0]} exited {proc.returncode}: {data}")
    return data


out = Path(tempfile.mkdtemp(prefix="vendor-run-", dir=".")).resolve()
print(f"Results: {out.name}/", flush=True)
envelope = read(ROOT / "demo" / f"mech_task_envelope_{PACK}_worked_example.json")
check(envelope["fields"]["country_code"] == "GB", "expected the GB sample")

# Change only the country code. ZZ is a deliberate limit of the format check.
for name, code, decision in [("allowed", "GB", "allow"), ("denied", "gb", "deny"), ("zz", "ZZ", "allow")]:
    fields = dict(envelope["fields"], country_code=code)
    save(out / f"{name}.json", fields)
    result = cli(out, f"{name}-result.json", "validate-pack", "--pack", PACK,
                 "--form-id", envelope["form_id"], "--fields", f"@{name}.json")["result"]
    reasons = ["invalid_format:country_code:iso2_country"] if code == "gb" else []
    check((result["decision"], result["reasons"]) == (decision, reasons), result)
    print(f"{code}: {result['decision']}", *result["reasons"])

# Keep billing_email required, but remove its format rule from a copy.
weak = out / "weakened"
(weak / "packs").mkdir(parents=True)
pack = read(ROOT / "policy_packs" / f"{PACK}.json")
del pack["field_rules"]["billing_email"]
save(weak / "packs" / f"{PACK}.json", pack)
for folder, packs, passed, errors, status in [
    (out, ROOT / "policy_packs", 15, 0, "PASS"), (weak, weak / "packs", 13, 1, "FAIL")
]:
    summary = cli(folder, None, "control-proof", "--cases-file", CASES, "--packs-dir", packs,
                  "--output-json", "controls.json")
    report = read(folder / "controls.json")
    check(summary == report["summary"], "saved controls disagree with CLI")
    metrics = ["cases_passed", "cases_total", "cases_failed", "false_allow", "false_deny", "control_status"]
    check([summary[k] for k in metrics] == [passed, 15, 15 - passed, errors, 0, status], summary)
    failures = {r["id"]: r["actual_decision"] for r in report["cases"] if not r["passed"]}
    expected = {"GLOBAL_DENY_BAD_EMAIL": "allow", "GLOBAL_DENY_COMPOUND": "deny"} if errors else {}
    check(failures == expected, failures)
    print(f"{'Original' if folder == out else 'No email rule'}: {status}, {passed}/15, false_allow={errors}")
    for row in report["cases"]:
        if not row["passed"]:
            check(row["missing_reasons"] == ["invalid_format:billing_email:email"], row)
            print(f"  {row['id']}: expected deny, got {row['actual_decision']}; missing", *row["missing_reasons"])

# Run the same command in separate fresh directories. The gate checks the record afterwards.
request = ["--action-cmd", COMMAND, "--allowed-command", COMMAND, "--enforce-blocking"]
trust = ["--trusted-envelope-json", "envelope.json", "--allowed-command", COMMAND]
receipt = ["--trusted-action-result-json", "action.json"]
for name, form, requested in [("allowed", "allowed", True), ("denied", "denied", True),
                              ("inspect-only", "denied", False)]:
    folder = out / name
    folder.mkdir()
    save(folder / "envelope.json", dict(envelope, fields=read(out / f"{form}.json")))
    allowed = form == "allowed"
    blocked = requested and not allowed
    shadow = cli(folder, "shadow.json", "mech-shadow", "--envelope-json", "envelope.json",
                 "--control-proof-report-json", "../controls.json", "--control-cases-file", CASES,
                 "--output-bound-bundle-json", "bundle.json", "--output-action-wrapper-json", "action.json",
                 *(request if requested else []), exit_code=2 if blocked else 0)
    marker = folder / "marker.txt"
    check(marker.read_bytes() == b"create_vendor_record\n" if allowed else not marker.exists(), name)
    check(shadow["verified"] is (not blocked) and shadow["mech_decision"] == ("allow" if allowed else "deny"), shadow)
    expected_error = "blocked_by_mech" if blocked else None if requested else "no_command"
    check(shadow["action_error_code"] == expected_error, shadow)
    gate = cli(folder, "gate.json", "mech-gate", "--bundle-json", "bundle.json",
               *(trust + receipt if requested else []), exit_code=7 if blocked else 0)
    check(gate["artifact_verified"] is True and gate["authorization_decision"] == shadow["mech_decision"]
          and gate["gate_decision"] == ("FAIL" if blocked else "PASS")
          and gate["side_effect_authorized"] is allowed
          and gate["reason_code"] == ("FAIL_EXECUTION" if blocked else "PASS"), gate)
    print(f"{name}: {shadow['action_error_code'] or shadow['action_wrapper_status']}, "
          f"gate={gate['gate_decision']}, side_effect_authorized={json.dumps(gate['side_effect_authorized'])}")

# Change one piece of evidence at a time; never repeat the action.
good = out / "allowed"
altered = read(good / "bundle.json")
altered["verification"]["payload"]["verified"] = False
save(good / "altered.json", altered)
for name, bundle, inputs in [
    ("missing-result", "bundle.json", trust),
    ("altered", "altered.json", trust + receipt),
    ("wrong-command", "bundle.json", trust[:-1] + ["echo other"] + receipt),
]:
    gate = cli(good, f"gate-{name}.json", "mech-gate", "--bundle-json", bundle, *inputs, exit_code=6)
    check(gate["reason_code"] == "FAIL_BINDING" and gate["side_effect_authorized"] is False, gate)
    print(f"{name}: {gate['reason_code']}")

check((good / "marker.txt").read_bytes() == b"create_vendor_record\n", "gate repeated the action")

for folder, report, options, reason in [
    (weak, "controls.json", ["--packs-dir", "packs"], "policy pack does not match gate-owned recomputation"),
    (out / "collision", "../controls.json", ["--output-bound-bundle-json", "envelope.json"],
     "output must be distinct from inputs"),
]:
    folder.mkdir(exist_ok=True)
    save(folder / "envelope.json", envelope)
    before = (folder / "envelope.json").read_bytes()
    error = cli(folder, "refusal.json", "mech-shadow", "--envelope-json", "envelope.json",
                "--control-proof-report-json", report, "--control-cases-file", CASES, *request, *options, exit_code=2)
    check(error["reason_code"] == "INVALID_INPUT" and reason in error["error_message"], error)
    check(not (folder / "marker.txt").exists() and (folder / "envelope.json").read_bytes() == before, folder)
    print(f"{folder.name}: {error['error_message']}; no marker")

# Same tool failure, two caller policies. The command creates a receipts
# directory where the CLI was about to write a file. No exception is mocked.
enqueue = "/bin/sh -c 'mkdir -p receipts && echo TAX-GB-001 >> import.txt'"
check(envelope["fields"]["tax_id"] == "TAX-GB-001", "unexpected supplier ID")
for policy in ("retry", "reconcile"):
    folder = out / policy
    folder.mkdir()
    save(folder / "envelope.json", envelope)
    args = ["mech-shadow", "--envelope-json", "envelope.json",
            "--control-proof-report-json", "../controls.json", "--control-cases-file", CASES,
            "--action-cmd", enqueue, "--allowed-command", enqueue, "--enforce-blocking",
            "--output-action-wrapper-json"]
    error = cli(folder, "error.json", *args, "receipts", exit_code=1)
    queue = folder / "import.txt"
    check(error["reason_code"] == "ACTION_REPORTING_FAILED" and error["execution_started"] is True
          and error["action_outcome"] == "succeeded" and error["action_wrapper_result"]["details"]["exit_code"] == 0,
          error)
    check(queue.read_bytes() == b"TAX-GB-001\n", "expected one entry after the first call")
    receipt_path = "receipts/action.json"
    if policy == "retry":
        # Deliberately wrong: treat the nonzero exit as a failed command.
        cli(folder, "second-call.json", *args, receipt_path)
        expected = 2
    else:
        # We verified the destination above. Save the captured result only.
        save(folder / receipt_path, error["action_wrapper_result"])
        check(read(folder / receipt_path) == error["action_wrapper_result"], "receipt mismatch")
        expected = 1
    rows = queue.read_bytes().splitlines()
    check(rows == [b"TAX-GB-001"] * expected, f"unexpected import rows: {policy}")
    print(f"{policy}: CLI exit 1, command succeeded, {len(rows)} import row{'s' if expected != 1 else ''}")


# Compare the files on disk, not the console summary. Only stable fields
# belong in the reference; paths and hashes can vary between runs.
reference = read(Path(__file__).with_name("reference.json"))
observed = {}
for name in ("retry", "reconcile"):
    error = read(out / name / "error.json")
    observed[f"{name}/error.json"] = {
        key: error[key] for key in ("reason_code", "execution_started", "action_outcome")
    }
    observed[f"{name}/import.txt"] = (out / name / "import.txt").read_text().splitlines()
for name in ("allowed", "denied", "inspect-only"):
    gate = read(out / name / "gate.json")
    observed[f"{name}/gate.json"] = {
        key: gate[key] for key in ("authorization_decision", "gate_decision", "side_effect_authorized")
    }
for name in ("controls.json", "weakened/controls.json"):
    summary = read(out / name)["summary"]
    observed[name] = {"summary": {key: summary[key] for key in
                      ("cases_passed", "cases_total", "false_allow", "control_status")}}
check(json.dumps(observed, sort_keys=True) == json.dumps(reference, sort_keys=True),
      "saved results differ from reference.json")
