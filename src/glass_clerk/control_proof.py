from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Mapping

from .output_paths import validate_output_paths
from .policy_packs import default_packs_dir, load_pack, policy_pack_paths, validate_with_pack
from .strict_json import load_object, write


@dataclass(frozen=True)
class ControlCase:
    case_id: str
    title: str
    fields: Mapping[str, Any]
    expected_decision: str
    expected_reasons: tuple[str, ...]
    reason_match_mode: str


def default_control_cases_path(pack_id: str) -> Path:
    if not isinstance(pack_id, str) or not pack_id.strip():
        raise ValueError("pack_id is required")
    return Path(
        str(
            resources.files("glass_clerk").joinpath(
                "resources", "control_cases", f"control_cases_{pack_id}.json"
            )
        )
    )


def load_control_cases(path: Path) -> dict[str, Any]:
    obj = load_object(path, label="control proof")
    if set(obj) != {"pack_id", "form_id", "cases"}:
        raise ValueError("control proof root fields mismatch")
    pack_id_raw = obj.get("pack_id")
    form_id_raw = obj.get("form_id")
    if not isinstance(pack_id_raw, str) or not isinstance(form_id_raw, str):
        raise ValueError("pack_id and form_id must be strings in control proof file")
    pack_id = pack_id_raw.strip()
    form_id = form_id_raw.strip()
    raw_cases = obj.get("cases")
    if not pack_id:
        raise ValueError("pack_id is required in control proof file")
    if not form_id:
        raise ValueError("form_id is required in control proof file")
    if pack_id != pack_id_raw or form_id != form_id_raw:
        raise ValueError("pack_id and form_id must be canonical without surrounding whitespace")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ValueError("cases must be a non-empty array")

    cases: list[ControlCase] = []
    seen_case_ids: set[str] = set()
    for idx, raw in enumerate(raw_cases, start=1):
        if not isinstance(raw, dict):
            raise ValueError(f"case at index {idx} must be an object")
        expected_fields = {"id", "title", "fields", "expected_decision", "expected_reasons"}
        if "reason_match_mode" in raw:
            expected_fields.add("reason_match_mode")
        if set(raw) != expected_fields:
            raise ValueError(f"case at index {idx} fields mismatch")
        case_id_raw = raw.get("id")
        if not isinstance(case_id_raw, str) or not case_id_raw.strip():
            raise ValueError(f"case at index {idx}: id must be a non-empty string")
        case_id = case_id_raw.strip()
        if case_id != case_id_raw:
            raise ValueError(f"case {case_id}: id must not contain surrounding whitespace")
        if case_id in seen_case_ids:
            raise ValueError(f"duplicate control case id: {case_id}")
        seen_case_ids.add(case_id)
        title_raw = raw.get("title")
        if not isinstance(title_raw, str) or not title_raw.strip():
            raise ValueError(f"case {case_id}: title must be a non-empty string")
        title = title_raw.strip()
        fields = raw.get("fields")
        if not isinstance(fields, dict):
            raise ValueError(f"case {case_id}: fields must be an object")
        expected_decision_raw = raw.get("expected_decision")
        if not isinstance(expected_decision_raw, str):
            raise ValueError(f"case {case_id}: expected_decision must be a string")
        expected_decision = expected_decision_raw.strip().lower()
        if expected_decision not in {"allow", "deny"}:
            raise ValueError(f"case {case_id}: expected_decision must be allow or deny")
        if expected_decision_raw != expected_decision:
            raise ValueError(f"case {case_id}: expected_decision must be canonical lowercase")
        expected_reasons_raw = raw.get("expected_reasons", [])
        if not isinstance(expected_reasons_raw, list) or any(not isinstance(item, str) for item in expected_reasons_raw):
            raise ValueError(f"case {case_id}: expected_reasons must be an array of strings")
        if any(not item for item in expected_reasons_raw) or len(expected_reasons_raw) != len(set(expected_reasons_raw)):
            raise ValueError(f"case {case_id}: expected_reasons must contain unique non-empty strings")
        expected_reasons = tuple(expected_reasons_raw)
        reason_match_mode_raw = raw.get("reason_match_mode", "exact")
        if not isinstance(reason_match_mode_raw, str):
            raise ValueError(f"case {case_id}: reason_match_mode must be a string")
        reason_match_mode = reason_match_mode_raw.strip().lower()
        if reason_match_mode not in {"exact", "subset"}:
            raise ValueError(f"case {case_id}: reason_match_mode must be exact or subset")
        if reason_match_mode_raw != reason_match_mode:
            raise ValueError(f"case {case_id}: reason_match_mode must be canonical lowercase")
        cases.append(
            ControlCase(
                case_id=case_id,
                title=title,
                fields=fields,
                expected_decision=expected_decision,
                expected_reasons=expected_reasons,
                reason_match_mode=reason_match_mode,
            )
        )

    return {"pack_id": pack_id, "form_id": form_id, "cases": cases}


def _evaluate_cases(pack_id: str, form_id: str, cases: list[ControlCase], packs_dir: Path | None) -> dict[str, Any]:
    pack = load_pack(pack_id, packs_dir or default_packs_dir())
    rows: list[dict[str, Any]] = []
    expected_allow = 0
    expected_deny = 0
    false_allow = 0
    false_deny = 0
    pass_count = 0

    for case in cases:
        out = validate_with_pack(form_id=form_id, fields=case.fields, pack=pack)
        result = out["result"]
        actual_decision = str(result["decision"])
        actual_reasons = list(result["reasons"])
        decision_match = actual_decision == case.expected_decision
        missing_reasons = [reason for reason in case.expected_reasons if reason not in actual_reasons]
        unexpected_reasons = [reason for reason in actual_reasons if reason not in case.expected_reasons]
        if case.reason_match_mode == "subset":
            reasons_match = not missing_reasons
            unexpected_reasons = []
        else:
            reasons_match = not missing_reasons and not unexpected_reasons
        passed = decision_match and reasons_match
        if passed:
            pass_count += 1

        if case.expected_decision == "allow":
            expected_allow += 1
            if actual_decision == "deny":
                false_deny += 1
        else:
            expected_deny += 1
            if actual_decision == "allow":
                false_allow += 1

        rows.append(
            {
                "id": case.case_id,
                "title": case.title,
                "expected_decision": case.expected_decision,
                "actual_decision": actual_decision,
                "expected_reasons": list(case.expected_reasons),
                "actual_reasons": actual_reasons,
                "reason_match_mode": case.reason_match_mode,
                "missing_reasons": missing_reasons,
                "unexpected_reasons": unexpected_reasons,
                "passed": passed,
                "result_hash": out["result_hash"],
            }
        )

    total = len(cases)
    fail_count = total - pass_count
    false_allow_rate = (false_allow / expected_deny) if expected_deny else 0.0
    false_deny_rate = (false_deny / expected_allow) if expected_allow else 0.0
    pass_rate = pass_count / total

    summary = {
        "pack_id": pack.pack_id,
        "workflow": pack.workflow,
        "stage": pack.stage,
        "description": pack.description,
        "cases_total": total,
        "cases_passed": pass_count,
        "cases_failed": fail_count,
        "pass_rate": round(pass_rate, 6),
        "expected_allow": expected_allow,
        "expected_deny": expected_deny,
        "false_allow": false_allow,
        "false_deny": false_deny,
        "false_allow_rate": round(false_allow_rate, 6),
        "false_deny_rate": round(false_deny_rate, 6),
        "control_status": "PASS" if fail_count == 0 and false_allow == 0 else "FAIL",
    }
    return {"summary": summary, "cases": rows}


def _render_markdown(report: Mapping[str, Any]) -> str:
    summary = report["summary"]
    rows = report["cases"]
    lines = [
        f"# Control Proof — {summary['pack_id']}",
        "",
        f"- Workflow: {summary['workflow']}",
        f"- Stage: {summary['stage']}",
        f"- Status: **{summary['control_status']}**",
        "",
        "## KPI Dashboard (False-Allow First)",
        f"- Cases: {summary['cases_total']}",
        f"- Pass rate: {summary['pass_rate']:.2%}",
        f"- False allow: {summary['false_allow']} (rate {summary['false_allow_rate']:.2%})",
        f"- False deny: {summary['false_deny']} (rate {summary['false_deny_rate']:.2%})",
        "",
        "## Case Matrix",
        "",
        "| Case | Expected | Actual | Passed |",
        "|---|---|---|---|",
    ]
    for row in rows:
        lines.append(f"| {row['id']} | {row['expected_decision']} | {row['actual_decision']} | {row['passed']} |")
    lines.append("")
    lines.append("## Notes")
    lines.append("- Control proof fails if any expected case fails or any false allow is observed.")
    lines.append("- Designed for deterministic regression review.")
    lines.append("")
    return "\n".join(lines)


def run_control_proof(
    *,
    cases_file: Path,
    packs_dir: Path | None = None,
    output_json: Path | None = None,
    output_md: Path | None = None,
    output_kpi_json: Path | None = None,
) -> dict[str, Any]:
    if any((output_json, output_md, output_kpi_json)):
        validate_output_paths(
            [output_json, output_md, output_kpi_json],
            inputs=[cases_file, *policy_pack_paths(packs_dir)],
        )
    loaded = load_control_cases(cases_file)
    report = _evaluate_cases(
        pack_id=loaded["pack_id"],
        form_id=loaded["form_id"],
        cases=loaded["cases"],
        packs_dir=packs_dir,
    )

    if output_json is not None:
        write(output_json, report)

    if output_md is not None:
        output_md.parent.mkdir(parents=True, exist_ok=True)
        output_md.write_text(_render_markdown(report), encoding="utf-8")

    if output_kpi_json is not None:
        output_kpi_json.parent.mkdir(parents=True, exist_ok=True)
        write(
            output_kpi_json,
            {
                    "pack_id": report["summary"]["pack_id"],
                    "cases_total": report["summary"]["cases_total"],
                    "pass_rate": report["summary"]["pass_rate"],
                    "false_allow": report["summary"]["false_allow"],
                    "false_allow_rate": report["summary"]["false_allow_rate"],
                    "false_deny": report["summary"]["false_deny"],
                    "false_deny_rate": report["summary"]["false_deny_rate"],
                    "control_status": report["summary"]["control_status"],
            },
        )

    return report
