from __future__ import annotations

import io
import json
import re
import tomllib
from pathlib import Path

import glass_clerk.terminal as terminal_module
from glass_clerk.terminal import GlassClerkTerminal


def _terminal(stdin_text: str = "") -> tuple[GlassClerkTerminal, io.StringIO]:
    stdin = io.StringIO(stdin_text)
    stdout = io.StringIO()
    app = GlassClerkTerminal(stdin=stdin, stdout=stdout)
    return app, stdout


def test_validate_command_emits_result_and_hash() -> None:
    app, out = _terminal()
    app.onecmd("validate")
    text = out.getvalue()
    assert "\"decision\": \"allow\"" in text
    assert "\"result_hash\":" in text


def test_strict_off_allows_unknown_field() -> None:
    app, out = _terminal()
    app.onecmd("clear-pack")
    app.onecmd("strict off")
    app.onecmd("set-allowed company_name,tax_id")
    app.fields["extra_note"] = "hello"
    app.onecmd("validate")
    text = out.getvalue()
    assert "strict_mode=False" in text
    assert "\"decision\": \"allow\"" in text


def test_edit_fields_updates_state_from_multiline_input() -> None:
    stdin_text = "{\n\"company_name\": \"Glass Clerk Labs\",\n\"tax_id\": \"12-3456789\"\n}\n.\n"
    app, out = _terminal(stdin_text=stdin_text)
    app.onecmd("edit-fields")
    assert app.fields["company_name"] == "Glass Clerk Labs"
    assert app.fields["tax_id"] == "12-3456789"
    assert "ok: fields updated" in out.getvalue()


def test_save_last_writes_json_file(tmp_path: Path) -> None:
    app, _ = _terminal()
    app.onecmd("validate")
    dest = tmp_path / "result.json"
    app.onecmd(f"save-last {dest}")
    assert dest.exists()
    data = json.loads(dest.read_text(encoding="utf-8"))
    assert data["result"]["spec"] == "glass_clerk_result_v1"


def test_terminal_preserves_explicit_empty_manual_controls() -> None:
    app, _ = _terminal()
    app.onecmd("clear-pack")
    app.required_fields = []
    app.allowed_fields = []
    app.fields = {}
    app.onecmd("validate")
    assert app.last_result is not None
    assert app.last_result["result"]["required_fields"] == []
    assert app.last_result["result"]["allowed_fields"] == []


def test_terminal_strict_empty_manual_controls_deny_submitted_fields() -> None:
    app, _ = _terminal()
    app.onecmd("clear-pack")
    app.required_fields = ["required"]
    app.allowed_fields = []
    app.strict_mode = True
    app.fields = {
        "required": "present",
        "unexpected": "attacker-controlled",
    }
    app.onecmd("validate")
    assert app.last_result is not None
    assert app.last_result["result"]["decision"] == "deny"
    assert app.last_result["result"]["reasons"] == [
        "unknown_field:required",
        "unknown_field:unexpected",
    ]


def test_canonical_pack_controls_cannot_mutate_ignored_state() -> None:
    app, out = _terminal()
    original = list(app.required_fields)
    app.onecmd("set-required ignored")
    assert app.required_fields == original
    assert "disabled in canonical-pack mode" in out.getvalue()


def test_save_last_invalid_path_is_deterministic(tmp_path: Path) -> None:
    app, out = _terminal()
    app.onecmd("validate")
    app.onecmd(f"save-last {tmp_path}")
    assert "error: save failed (IsADirectoryError)" in out.getvalue()


def test_use_pack_then_validate_emits_pack_metadata() -> None:
    app, out = _terminal()
    app.onecmd("use-pack vendor_onboarding_a_v1")
    app.onecmd("validate")
    text = out.getvalue()
    assert "active_pack_id=vendor_onboarding_a_v1" in text
    assert "\"pack_id\": \"vendor_onboarding_a_v1\"" in text


def test_can_use_curses_false_when_curses_module_missing(monkeypatch) -> None:
    monkeypatch.setattr(terminal_module, "curses", None)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(terminal_module.os, "isatty", lambda _: True)
    assert terminal_module._can_use_curses() is False


def test_run_curses_tui_falls_back_to_cmdloop_when_curses_missing(monkeypatch) -> None:
    app, _ = _terminal()
    called = {"cmdloop": False}

    def _fake_cmdloop() -> None:
        called["cmdloop"] = True

    monkeypatch.setattr(terminal_module, "curses", None)
    monkeypatch.setattr(app, "cmdloop", _fake_cmdloop)
    assert terminal_module._run_curses_tui(app) == 0
    assert called["cmdloop"] is True


def test_tui_header_contract_constants() -> None:
    assert terminal_module.GLASS_CLERK_TUI_TITLE == "Terminal TUI"
    assert re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", terminal_module.GLASS_CLERK_TUI_VERSION)
    assert terminal_module.GLASS_CLERK_TUI_VERSION == terminal_module.APP_REV


def test_tui_source_fallback_matches_package_version(monkeypatch) -> None:
    def missing(name):
        raise terminal_module.importlib_metadata.PackageNotFoundError(name)

    monkeypatch.setattr(terminal_module.importlib_metadata, "version", missing)
    with (Path(__file__).resolve().parents[1] / "pyproject.toml").open("rb") as project:
        assert terminal_module._tui_version() == "v" + tomllib.load(project)["project"]["version"]


def test_tui_default_save_path_is_untracked_runtime_state() -> None:
    assert terminal_module.SAVE_LAST_PATH == Path(".local_scratch/glass-clerk/last_result.json")


def test_tui_header_contract_template_present() -> None:
    source = Path(terminal_module.__file__).read_text(encoding="utf-8")
    assert "build_header_identity_line(" in source


def test_tui_header_helper_right_justifies_version() -> None:
    line = terminal_module.build_header_identity_line(
        terminal_module.APP_NAME,
        terminal_module.GLASS_CLERK_TUI_TITLE,
        terminal_module.GLASS_CLERK_TUI_VERSION,
        90,
        context_suffix="Form:vendor_onboarding Pack:none",
    )
    assert line.endswith(f" {terminal_module.GLASS_CLERK_TUI_VERSION} ")
    assert "Glass Clerk :: Terminal TUI" in line


def test_tui_header_helper_truncates_left_first_when_narrow() -> None:
    version = terminal_module.GLASS_CLERK_TUI_VERSION
    line = terminal_module.build_header_identity_line(
        terminal_module.APP_NAME,
        terminal_module.GLASS_CLERK_TUI_TITLE,
        version,
        24,
        context_suffix="Form:vendor_onboarding Pack:vendor_onboarding_b_global_v1",
    )
    assert len(line) == 24
    assert line.endswith(f" {version} ")


def test_tui_header_helper_preserves_right_segment_when_very_narrow() -> None:
    version = terminal_module.GLASS_CLERK_TUI_VERSION
    line = terminal_module.build_header_identity_line(
        terminal_module.APP_NAME,
        terminal_module.GLASS_CLERK_TUI_TITLE,
        version,
        len(f" {version} "),
    )
    assert line == f" {version} "
