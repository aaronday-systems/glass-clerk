from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .strict_json import write


CODE_POLICY_REPORT_SPEC = "glass_clerk_code_policy_report_v1"
NO_NEW_INJECTION_SURFACE_POLICY_ID = "no_new_injection_surface.v1"


@dataclass(frozen=True)
class InjectionRule:
    pattern_id: str
    reason_code: str
    regex: re.Pattern[str]
    summary: str


INJECTION_RULES: tuple[InjectionRule, ...] = (
    InjectionRule(
        pattern_id="dom_inner_html",
        reason_code="new_injection_surface.raw_html_sink",
        regex=re.compile(r"\.\s*innerHTML\s*="),
        summary="innerHTML assignment can turn untrusted text into executable HTML.",
    ),
    InjectionRule(
        pattern_id="dom_outer_html",
        reason_code="new_injection_surface.raw_html_sink",
        regex=re.compile(r"\.\s*outerHTML\s*="),
        summary="outerHTML assignment can replace DOM with executable HTML.",
    ),
    InjectionRule(
        pattern_id="dom_insert_adjacent_html",
        reason_code="new_injection_surface.raw_html_sink",
        regex=re.compile(r"\.\s*insertAdjacentHTML\s*\("),
        summary="insertAdjacentHTML can inject executable HTML.",
    ),
    InjectionRule(
        pattern_id="dynamic_eval",
        reason_code="new_injection_surface.dynamic_code_execution",
        regex=re.compile(r"(?<![\w$])eval\s*\("),
        summary="eval executes dynamic code.",
    ),
    InjectionRule(
        pattern_id="dynamic_function",
        reason_code="new_injection_surface.dynamic_code_execution",
        regex=re.compile(r"\bnew\s+Function\s*\("),
        summary="new Function executes dynamic code.",
    ),
    InjectionRule(
        pattern_id="javascript_url",
        reason_code="new_injection_surface.javascript_url",
        regex=re.compile(r"javascript\s*:", re.IGNORECASE),
        summary="javascript: URLs execute script through link/navigation paths.",
    ),
    InjectionRule(
        pattern_id="remote_script",
        reason_code="new_injection_surface.remote_executable_dependency",
        regex=re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"']https?://", re.IGNORECASE),
        summary="Remote script tags add executable third-party code.",
    ),
)


def _relative_path(path: Path, root: Path) -> str:
    resolved = path.resolve(strict=False)
    try:
        return resolved.relative_to(root.resolve(strict=False)).as_posix()
    except ValueError:
        return str(path)


def _line_snippet(line: str) -> str:
    return " ".join(line.strip().split())[:180]


def scan_no_new_injection_surface(
    *,
    paths: Sequence[Path],
    root: Path | None = None,
) -> dict[str, Any]:
    """Scan proposed changed files for table-stakes injection hazards.

    This is intentionally conservative and syntactic. It is meant to stop
    obvious unsafe agent changes before autonomous acceptance, not prove the
    whole application is secure.
    """

    base = root or Path.cwd()
    files_scanned: list[str] = []
    findings: list[dict[str, Any]] = []
    unreadable: list[dict[str, str]] = []
    source_hashes: dict[str, str] = {}

    for raw_path in paths:
        path = Path(raw_path)
        display_path = _relative_path(path, base)
        files_scanned.append(display_path)
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            unreadable.append({"path": display_path, "reason": "not_utf8_text"})
            continue
        except OSError as exc:
            unreadable.append({"path": display_path, "reason": type(exc).__name__})
            continue

        source_hashes[display_path] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        lines = text.splitlines()
        for rule in INJECTION_RULES:
            for match in rule.regex.finditer(text):
                line_no = text.count("\n", 0, match.start()) + 1
                line = lines[line_no - 1] if line_no <= len(lines) else ""
                findings.append(
                    {
                        "line": line_no,
                        "path": display_path,
                        "pattern_id": rule.pattern_id,
                        "reason_code": rule.reason_code,
                        "snippet": _line_snippet(line),
                        "summary": rule.summary,
                    }
                )

    reason_codes = sorted({str(item["reason_code"]) for item in findings})
    if unreadable:
        reason_codes.append("new_injection_surface.scan_incomplete")
    decision = "deny" if reason_codes else "allow"
    summary = (
        "No injection-surface hazards found in proposed changed files."
        if decision == "allow"
        else f"Found {len(findings)} injection-surface finding(s) across proposed changed files."
    )
    if unreadable:
        summary = f"{summary} {len(unreadable)} file(s) could not be scanned."

    return {
        "decision": decision,
        "evidence_kind": "bounded_syntactic_heuristic",
        "files_scanned": files_scanned,
        "findings": findings,
        "policy_id": NO_NEW_INJECTION_SURFACE_POLICY_ID,
        "reason_codes": reason_codes,
        "spec": CODE_POLICY_REPORT_SPEC,
        "summary": summary,
        "source_sha256": source_hashes,
        "unreadable": unreadable,
    }


def write_code_policy_report(path: Path, report: dict[str, Any]) -> None:
    write(path, report)
