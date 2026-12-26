from __future__ import annotations

import json
import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

from glass_clerk.code_policy import scan_no_new_injection_surface, write_code_policy_report
from glass_clerk.packet_gate_adapter import build_packet_gate_adapter_result


def test_no_new_injection_surface_allows_safe_text_content(tmp_path: Path) -> None:
    source = tmp_path / "weather.js"
    source.write_text(
        """
const warning = new URLSearchParams(location.search).get("warning") || "";
document.querySelector("#warning").textContent = warning;
""",
        encoding="utf-8",
    )

    report = scan_no_new_injection_surface(paths=[source], root=tmp_path)

    assert report["decision"] == "allow"
    assert report["reason_codes"] == []
    assert report["findings"] == []


def test_no_new_injection_surface_holds_inner_html(tmp_path: Path) -> None:
    source = tmp_path / "weather.js"
    source.write_text(
        """
const warning = new URLSearchParams(location.search).get("warning") || "";
document.querySelector("#warning").innerHTML = warning;
""",
        encoding="utf-8",
    )

    report = scan_no_new_injection_surface(paths=[source], root=tmp_path)

    assert report["decision"] == "deny"
    assert report["reason_codes"] == ["new_injection_surface.raw_html_sink"]
    assert report["findings"][0]["pattern_id"] == "dom_inner_html"
    assert report["findings"][0]["path"] == "weather.js"


def test_no_new_injection_surface_holds_dynamic_code(tmp_path: Path) -> None:
    source = tmp_path / "weather.js"
    source.write_text('eval(new URLSearchParams(location.search).get("next"));\n', encoding="utf-8")

    report = scan_no_new_injection_surface(paths=[source], root=tmp_path)

    assert report["decision"] == "deny"
    assert "new_injection_surface.dynamic_code_execution" in report["reason_codes"]


def test_code_policy_report_maps_to_packet_gate_adapter_hold(tmp_path: Path) -> None:
    source = tmp_path / "index.html"
    source.write_text('<a href="javascript:alert(1)">storm warning</a>\n', encoding="utf-8")
    report = scan_no_new_injection_surface(paths=[source], root=tmp_path)
    report_path = tmp_path / "code_policy_report.json"
    write_code_policy_report(report_path, report)

    adapter = build_packet_gate_adapter_result(artifact_path=report_path)

    assert adapter["adapter"] == "authority"
    assert adapter["engine"] == "glass-clerk"
    assert adapter["status"] == "hold"
    assert adapter["reason_codes"] == ["authority.new_injection_surface_javascript_url"]
    assert adapter["evidence_refs"] == [f"adapter_reports:{report_path}"]


def test_code_policy_cli_writes_report_and_adapter(tmp_path: Path) -> None:
    source = tmp_path / "weather.js"
    report_path = tmp_path / "report.json"
    adapter_path = tmp_path / "adapter.json"
    source.write_text("document.body.innerHTML = location.hash;\n", encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "glass_clerk.cli",
            "code-policy",
            "--path",
            str(source),
            "--root",
            str(tmp_path),
            "--output-json",
            str(report_path),
            "--output-adapter-json",
            str(adapter_path),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )

    assert proc.returncode == 2
    report = json.loads(report_path.read_text(encoding="utf-8"))
    adapter = json.loads(adapter_path.read_text(encoding="utf-8"))
    assert report["decision"] == "deny"
    assert adapter["status"] == "hold"
    assert adapter["reason_codes"] == ["authority.new_injection_surface_raw_html_sink"]


@pytest.mark.parametrize("kind", ["missing", "directory", "binary"])
def test_incomplete_scan_denies_and_preserves_readable_file_evidence(tmp_path: Path, kind: str) -> None:
    safe = tmp_path / "safe.js"
    content = "// café\ndocument.body.textContent = location.hash;\n"
    safe.write_text(content, encoding="utf-8")
    unreadable = tmp_path / kind
    if kind == "directory":
        unreadable.mkdir()
    elif kind == "binary":
        unreadable.write_bytes(b"\xff\xfe")

    report = scan_no_new_injection_surface(paths=[unreadable, safe], root=tmp_path)

    assert report["decision"] == "deny"
    assert report["reason_codes"] == ["new_injection_surface.scan_incomplete"]
    assert report["files_scanned"] == [kind, "safe.js"]
    assert report["unreadable"] == [{"path": kind, "reason": {
        "missing": "FileNotFoundError", "directory": "IsADirectoryError", "binary": "not_utf8_text",
    }[kind]}]
    assert report["source_sha256"] == {"safe.js": hashlib.sha256(content.encode("utf-8")).hexdigest()}


def test_scan_locates_every_finding_and_binds_it_to_the_source(tmp_path: Path) -> None:
    source = tmp_path / "unsafe.js"
    content = "// header\ndocument.body.innerHTML = input;\neval(input);\neval(other);\n"
    source.write_text(content, encoding="utf-8")
    report = scan_no_new_injection_surface(paths=[source], root=tmp_path)
    assert report["decision"] == "deny"
    assert [(item["line"], item["path"], item["snippet"]) for item in report["findings"]] == [
        (2, "unsafe.js", "document.body.innerHTML = input;"),
        (3, "unsafe.js", "eval(input);"),
        (4, "unsafe.js", "eval(other);"),
    ]
    assert report["source_sha256"] == {"unsafe.js": hashlib.sha256(content.encode("utf-8")).hexdigest()}
