from __future__ import annotations

import cmd
import io
import os
from dataclasses import dataclass, field
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any, TextIO

from .core import Policy, decision_hash, validate_form
from .policy_packs import PolicyPack, default_packs_dir, list_packs, load_pack, policy_artifact_payload, validate_with_pack
from .strict_json import loads, pretty_dumps, write

try:
    import curses
except ImportError:  # pragma: no cover - platform-dependent availability
    curses = None  # type: ignore[assignment]


def _split_csv(value: str) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


class GlassClerkTerminal(cmd.Cmd):
    intro = (
        "Glass Clerk Terminal v1\n"
        "Commands: show, set-form, set-required, set-allowed, strict, load-fields,\n"
        "          edit-fields, validate, save-last, reset,\n"
        "          list-packs, use-pack, clear-pack, quit\n"
    )
    prompt = "glass-clerk> "

    def __init__(
        self,
        *,
        form_id: str = "vendor-onboarding-v1",
        required_fields: list[str] | None = None,
        allowed_fields: list[str] | None = None,
        strict_mode: bool = True,
        fields: dict[str, Any] | None = None,
        packs_dir: Path | None = None,
        active_pack_id: str = "",
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        super().__init__(stdin=stdin, stdout=stdout)
        self.form_id = form_id
        self.required_fields = required_fields if required_fields is not None else ["company_name", "tax_id", "country_code", "billing_email"]
        self.allowed_fields = allowed_fields if allowed_fields is not None else [
            "company_name",
            "tax_id",
            "country_code",
            "billing_email",
            "contact_name",
            "payment_terms",
        ]
        self.strict_mode = strict_mode
        self.fields = fields if fields is not None else {
            "company_name": "Glass Clerk Labs",
            "tax_id": "TAX-001",
            "country_code": "GB",
            "billing_email": "ops@glassclerk.example",
        }
        self.packs_dir = packs_dir or default_packs_dir()
        self.active_pack: PolicyPack | None = None
        if active_pack_id.strip():
            self.active_pack = load_pack(active_pack_id, self.packs_dir)
        else:
            preferred_pack_id = self._preferred_default_pack_id()
            if preferred_pack_id is not None:
                self.active_pack = load_pack(preferred_pack_id, self.packs_dir)
        if self.active_pack is not None:
            self._sync_pack_controls()
        self.last_result: dict[str, Any] | None = None
        self._last_validation_state: str | None = None

    def _write(self, text: str) -> None:
        self.stdout.write(text + "\n")

    def onecmd(self, line: str):
        normalized = line.lstrip()
        if normalized:
            cmd_name, sep, rest = normalized.partition(" ")
            cmd_name = cmd_name.replace("-", "_")
            line = f"{cmd_name}{sep}{rest}"
        return super().onecmd(line)

    def _state(self) -> dict[str, Any]:
        return {
            "form_id": self.form_id,
            "required_fields": self.required_fields,
            "allowed_fields": self.allowed_fields,
            "strict_mode": self.strict_mode,
            "fields": self.fields,
            "packs_dir": str(self.packs_dir),
            "active_pack_id": self.active_pack.pack_id if self.active_pack else None,
            "policy_mode": "canonical_pack" if self.active_pack else "manual",
        }

    def _policy(self) -> Policy:
        return Policy.from_inputs(
            required_fields=self.required_fields,
            allowed_fields=self.allowed_fields,
            strict_mode=self.strict_mode,
        )

    def _validation_state(self) -> str:
        return decision_hash({
            **self._state(),
            "pack": policy_artifact_payload(self.active_pack) if self.active_pack else None,
        })

    @property
    def last_result_status(self) -> str:
        if self.last_result is None:
            return "none"
        try:
            return "current" if self._last_validation_state == self._validation_state() else "stale"
        except (TypeError, ValueError):
            return "stale"

    def _preferred_default_pack_id(self) -> str | None:
        pack_ids = {pack.pack_id for pack in list_packs(self.packs_dir)}
        for candidate in ("vendor_onboarding_b_global_v1", "vendor_onboarding_b_v1", "vendor_onboarding_b_au_v1"):
            if candidate in pack_ids:
                return candidate
        return None

    def _sync_pack_controls(self) -> None:
        if self.active_pack is None:
            return
        self.form_id = self.active_pack.form_id
        self.required_fields = list(self.active_pack.required_fields)
        self.allowed_fields = list(self.active_pack.allowed_fields)
        self.strict_mode = self.active_pack.strict_mode

    def _manual_mode_required(self, command: str) -> bool:
        if self.active_pack is None:
            return False
        self._write(f"error: {command} is disabled in canonical-pack mode; run clear-pack for manual mode")
        return True

    def _parse_json_obj(self, raw: str) -> dict[str, Any]:
        data = loads(raw)
        if not isinstance(data, dict):
            raise ValueError("fields must be a JSON object")
        return data

    def do_show(self, arg: str) -> bool | None:
        """show: print current terminal state."""
        _ = arg
        self._write(pretty_dumps({**self._state(), "last_result_status": self.last_result_status}))
        return None

    def do_set_form(self, arg: str) -> bool | None:
        """set-form <form_id>: set active form id."""
        if self._manual_mode_required("set-form"):
            return None
        form_id = arg.strip()
        if not form_id:
            self._write("usage: set-form <form_id>")
            return None
        self.form_id = form_id
        self._write(f"ok: form_id={self.form_id}")
        return None

    def do_set_required(self, arg: str) -> bool | None:
        """set-required <csv>: set required fields."""
        if self._manual_mode_required("set-required"):
            return None
        self.required_fields = _split_csv(arg.strip())
        self._write(f"ok: required_fields={self.required_fields}")
        return None

    def do_set_allowed(self, arg: str) -> bool | None:
        """set-allowed <csv>: set allowed fields."""
        if self._manual_mode_required("set-allowed"):
            return None
        self.allowed_fields = _split_csv(arg.strip())
        self._write(f"ok: allowed_fields={self.allowed_fields}")
        return None

    def do_strict(self, arg: str) -> bool | None:
        """strict on|off: toggle strict mode."""
        if self._manual_mode_required("strict"):
            return None
        value = arg.strip().lower()
        if value in {"on", "true", "1"}:
            self.strict_mode = True
        elif value in {"off", "false", "0"}:
            self.strict_mode = False
        else:
            self._write("usage: strict on|off")
            return None
        self._write(f"ok: strict_mode={self.strict_mode}")
        return None

    def do_load_fields(self, arg: str) -> bool | None:
        """load-fields <path>: load fields from JSON file."""
        raw_path = arg.strip()
        if not raw_path:
            self._write("usage: load-fields <path>")
            return None
        path = Path(raw_path)
        try:
            raw = path.read_text(encoding="utf-8")
            self.fields = self._parse_json_obj(raw)
        except Exception as exc:  # pragma: no cover - exact IO errors vary
            self._write(f"error: {exc}")
            return None
        self._write(f"ok: loaded {path}")
        return None

    def do_edit_fields(self, arg: str) -> bool | None:
        """edit-fields: paste JSON object, end with a single dot line."""
        _ = arg
        self._write("paste JSON fields, then enter a single '.' line to finish")
        lines: list[str] = []
        while True:
            line = self.stdin.readline()
            if not line:
                break
            line = line.rstrip("\n")
            if line == ".":
                break
            lines.append(line)

        raw = "\n".join(lines).strip()
        if not raw:
            self._write("no update: empty input")
            return None
        try:
            self.fields = self._parse_json_obj(raw)
            self._write("ok: fields updated")
        except Exception as exc:
            self._write(f"error: {exc}")
        return None

    def do_validate(self, arg: str) -> bool | None:
        """validate: run form validation with current state."""
        _ = arg
        self._last_validation_state = None
        try:
            validation_state = self._validation_state()
            if self.active_pack is not None:
                out = validate_with_pack(form_id=self.form_id, fields=self.fields, pack=self.active_pack)
            else:
                result = validate_form(self.form_id, self.fields, self._policy())
                out = {"result": result, "result_hash": decision_hash(result)}
        except Exception as exc:
            self._write(f"error: {exc}")
            return None
        self.last_result = out
        self._last_validation_state = validation_state
        self._write(pretty_dumps(out))
        return None

    def do_save_last(self, arg: str) -> bool | None:
        """save-last <path>: save last validation output as JSON."""
        raw_path = arg.strip()
        if not raw_path:
            self._write("usage: save-last <path>")
            return None
        path = Path(raw_path)
        if self.last_result is None:
            self._write("error: no result yet (run validate first)")
            return None
        if self.last_result_status == "stale":
            self._write("warning: saving a historical result; current inputs need validation")
        try:
            write(path, self.last_result)
        except OSError as exc:
            self._write(f"error: save failed ({type(exc).__name__})")
            return None
        self._write(f"ok: wrote {path}")
        return None

    def do_reset(self, arg: str) -> bool | None:
        """reset: restore default demo state."""
        _ = arg
        self.form_id = "vendor-onboarding-v1"
        self.required_fields = ["company_name", "tax_id", "country_code", "billing_email"]
        self.allowed_fields = ["company_name", "tax_id", "country_code", "billing_email", "contact_name", "payment_terms"]
        self.strict_mode = True
        self.fields = {
            "company_name": "Glass Clerk Labs",
            "tax_id": "TAX-001",
            "country_code": "GB",
            "billing_email": "ops@glassclerk.example",
        }
        self.last_result = None
        self._last_validation_state = None
        preferred_pack_id = self._preferred_default_pack_id()
        self.active_pack = load_pack(preferred_pack_id, self.packs_dir) if preferred_pack_id is not None else None
        self._sync_pack_controls()
        self._write("ok: reset complete")
        return None

    def do_list_packs(self, arg: str) -> bool | None:
        """list-packs: show available policy packs."""
        _ = arg
        packs = list_packs(self.packs_dir)
        out = [
            {
                "pack_id": p.pack_id,
                "workflow": p.workflow,
                "stage": p.stage,
                "strict_mode": p.strict_mode,
                "description": p.description,
            }
            for p in packs
        ]
        self._write(pretty_dumps(out))
        return None

    def do_use_pack(self, arg: str) -> bool | None:
        """use-pack <pack_id>: activate a named policy pack."""
        pack_id = arg.strip()
        if not pack_id:
            self._write("usage: use-pack <pack_id>")
            return None
        try:
            self.active_pack = load_pack(pack_id, self.packs_dir)
        except Exception as exc:
            self._write(f"error: {exc}")
            return None
        self._sync_pack_controls()
        self._write(f"ok: active_pack_id={self.active_pack.pack_id}")
        return None

    def do_clear_pack(self, arg: str) -> bool | None:
        """clear-pack: disable active policy pack and return to manual policy state."""
        _ = arg
        self.active_pack = None
        self._write("ok: active pack cleared")
        return None

    def do_quit(self, arg: str) -> bool:
        """quit: exit terminal."""
        _ = arg
        self._write("bye")
        return True

    def do_exit(self, arg: str) -> bool:
        """exit: exit terminal."""
        return self.do_quit(arg)

    def do_EOF(self, arg: str) -> bool:
        _ = arg
        self._write("bye")
        return True


def run_terminal(
    *,
    form_id: str = "vendor-onboarding-v1",
    required_fields: list[str] | None = None,
    allowed_fields: list[str] | None = None,
    strict_mode: bool = True,
    fields: dict[str, Any] | None = None,
    packs_dir: Path | None = None,
    active_pack_id: str = "",
) -> int:
    app = GlassClerkTerminal(
        form_id=form_id,
        required_fields=required_fields,
        allowed_fields=allowed_fields,
        strict_mode=strict_mode,
        fields=fields,
        packs_dir=packs_dir,
        active_pack_id=active_pack_id,
    )
    if _can_use_curses():
        return _run_curses_tui(app)
    app.cmdloop()
    return 0


@dataclass(frozen=True)
class Theme:
    normal: int
    selected: int
    header: int
    tabs: int
    footer: int
    ok: int
    warn: int
    err: int
    inactive: int
    bold: int


@dataclass
class TuiState:
    selected: int = 0
    active_tab: int = 0
    output_lines: list[str] = field(default_factory=list)
    output_top: int = 0
    message: str = ""


@dataclass(frozen=True)
class MenuItem:
    key: str
    label: str


MENU_ITEMS: list[MenuItem] = [
    MenuItem("validate", "Validate Current Fields"),
    MenuItem("show", "Show Full State JSON"),
    MenuItem("toggle_strict", "Toggle Strict Mode"),
    MenuItem("use_pack_a", "Use Pack: vendor_onboarding_a_v1"),
    MenuItem("use_pack_b_global", "Use Pack: vendor_onboarding_b_global_v1"),
    MenuItem("use_pack_b_us", "Use Pack: vendor_onboarding_b_v1"),
    MenuItem("use_pack_b_au", "Use Pack: vendor_onboarding_b_au_v1"),
    MenuItem("clear_pack", "Clear Active Pack"),
    MenuItem("save_last", "Save Last Result -> .local_scratch/glass-clerk/last_result.json"),
    MenuItem("reset", "Reset Demo State"),
    MenuItem("quit", "Quit"),
]

TAB_LABELS = ["State", "Output"]
APP_NAME = "Glass Clerk"
GLASS_CLERK_TUI_TITLE = "Terminal TUI"


def _tui_version() -> str:
    try:
        return f"v{importlib_metadata.version('glass-clerk')}"
    except importlib_metadata.PackageNotFoundError:
        return "v0.1.1"


APP_REV = _tui_version()
GLASS_CLERK_TUI_VERSION = APP_REV
DIVIDER = "|"
MIN_COLS = 80
MIN_ROWS = 24
SAVE_LAST_PATH = Path(".local_scratch/glass-clerk/last_result.json")


def _can_use_curses() -> bool:
    if curses is None:
        return False
    return bool(os.environ.get("TERM")) and os.isatty(0) and os.isatty(1)


def _init_theme() -> Theme:
    if curses is None:  # pragma: no cover - guarded by _can_use_curses
        return Theme(
            normal=0,
            selected=0,
            header=0,
            tabs=0,
            footer=0,
            ok=0,
            warn=0,
            err=0,
            inactive=0,
            bold=0,
        )

    normal = curses.A_NORMAL
    selected = curses.A_REVERSE
    header = curses.A_REVERSE
    tabs = curses.A_REVERSE
    footer = curses.A_NORMAL
    ok = curses.A_BOLD
    warn = curses.A_BOLD
    err = curses.A_BOLD
    inactive = curses.A_DIM

    if curses.has_colors():
        try:
            curses.start_color()
            curses.use_default_colors()
            bg = curses.COLOR_BLACK
            pale_blue = 153 if getattr(curses, "COLORS", 0) >= 256 else curses.COLOR_CYAN
            blue_grey = 67 if getattr(curses, "COLORS", 0) >= 256 else curses.COLOR_BLUE
            ok_blue = 111 if getattr(curses, "COLORS", 0) >= 256 else curses.COLOR_CYAN

            curses.init_pair(1, pale_blue, bg)   # normal text
            curses.init_pair(2, bg, blue_grey)   # selected/header/tabs
            curses.init_pair(3, ok_blue, bg)     # ok text
            curses.init_pair(4, pale_blue, bg)   # warn text
            curses.init_pair(5, curses.COLOR_RED, bg)  # err text
            curses.init_pair(6, blue_grey, bg)   # inactive text

            normal = curses.color_pair(1)
            selected = curses.color_pair(2)
            header = curses.color_pair(6)
            tabs = curses.color_pair(2)
            footer = curses.color_pair(1)
            ok = curses.color_pair(3) | curses.A_BOLD
            warn = curses.color_pair(4) | curses.A_BOLD
            err = curses.color_pair(5) | curses.A_BOLD
            inactive = curses.color_pair(6) | curses.A_DIM
        except curses.error:
            pass

    return Theme(
        normal=normal,
        selected=selected,
        header=header,
        tabs=tabs,
        footer=footer,
        ok=ok,
        warn=warn,
        err=err,
        inactive=inactive,
        bold=normal | curses.A_BOLD,
    )


def _safe_addstr(win: Any, y: int, x: int, text: str, attr: int = 0) -> None:
    max_y, max_x = win.getmaxyx()
    if y < 0 or y >= max_y or x >= max_x:
        return
    if x < 0:
        text = text[-x:]
        x = 0
    if x >= max_x:
        return
    text = text[: max_x - x]
    try:
        win.addstr(y, x, text, attr)
    except Exception as exc:
        if curses is not None and isinstance(exc, curses.error):
            return
        raise


def build_header_identity_line(
    app_name: str,
    tui_title: str,
    tui_version: str,
    width: int,
    context_suffix: str = "",
) -> str:
    w = max(0, int(width or 0))
    if w <= 0:
        return ""
    ctx = f" :: {context_suffix}" if context_suffix.strip() else ""
    left = f" {app_name} :: {tui_title}{ctx}"
    version = f" {tui_version} "
    if len(version) >= w:
        return version[-w:]
    left_w = max(0, w - len(version))
    return left[:left_w].ljust(left_w) + version


def _run_command_capture(app: GlassClerkTerminal, line: str) -> list[str]:
    sink = io.StringIO()
    old = app.stdout
    app.stdout = sink
    try:
        app.onecmd(line)
    finally:
        app.stdout = old
    text = sink.getvalue().rstrip("\n")
    return text.splitlines() if text else [f"ok: {line}"]


def _menu_action(app: GlassClerkTerminal, state: TuiState, key: str) -> bool:
    if key == "validate":
        state.output_lines = _run_command_capture(app, "validate")
        state.active_tab = 1
        return False
    if key == "show":
        state.output_lines = _run_command_capture(app, "show")
        state.active_tab = 1
        return False
    if key == "toggle_strict":
        arg = "off" if app.strict_mode else "on"
        state.output_lines = _run_command_capture(app, f"strict {arg}")
        return False
    if key == "use_pack_a":
        state.output_lines = _run_command_capture(app, "use-pack vendor_onboarding_a_v1")
        return False
    if key == "use_pack_b_global":
        state.output_lines = _run_command_capture(app, "use-pack vendor_onboarding_b_global_v1")
        return False
    if key == "use_pack_b_us":
        state.output_lines = _run_command_capture(app, "use-pack vendor_onboarding_b_v1")
        return False
    if key == "use_pack_b_au":
        state.output_lines = _run_command_capture(app, "use-pack vendor_onboarding_b_au_v1")
        return False
    if key == "clear_pack":
        state.output_lines = _run_command_capture(app, "clear-pack")
        return False
    if key == "save_last":
        state.output_lines = _run_command_capture(app, f"save-last {SAVE_LAST_PATH}")
        return False
    if key == "reset":
        state.output_lines = _run_command_capture(app, "reset")
        return False
    if key == "quit":
        return True
    return False


def _state_lines(app: GlassClerkTerminal) -> list[str]:
    lines: list[str] = []
    lines.append(f"form_id: {app.form_id}")
    lines.append(f"strict_mode: {app.strict_mode}")
    lines.append(f"active_pack_id: {app.active_pack.pack_id if app.active_pack else 'none'}")
    lines.append(f"packs_dir: {app.packs_dir}")
    lines.append("")
    lines.append("required_fields:")
    for item in app.required_fields:
        lines.append(f"  - {item}")
    lines.append("")
    lines.append("allowed_fields:")
    for item in app.allowed_fields:
        lines.append(f"  - {item}")
    lines.append("")
    lines.append("fields:")
    for key, value in sorted(app.fields.items()):
        lines.append(f"  {key}: {value}")
    lines.append("")
    lines.append(f"last_result_status: {app.last_result_status}")
    if app.last_result is None:
        lines.append("last_result: none")
    else:
        result = app.last_result.get("result", {})
        if isinstance(result, dict):
            lines.append(f"last_result.decision: {result.get('decision', 'unknown')}")
            lines.append(f"last_result.form_id: {result.get('form_id', app.form_id)}")
        lines.append(f"last_result_hash: {app.last_result.get('result_hash', 'n/a')}")
    return lines


def _draw_tui(stdscr: Any, theme: Theme, app: GlassClerkTerminal, state: TuiState) -> None:
    stdscr.erase()
    height, width = stdscr.getmaxyx()
    if width < MIN_COLS or height < MIN_ROWS:
        _safe_addstr(
            stdscr,
            0,
            0,
            f"Window too small: need >= {MIN_COLS}x{MIN_ROWS}, current={width}x{height}",
            theme.err,
        )
        stdscr.refresh()
        return

    active_pack = app.active_pack.pack_id if app.active_pack else "none"
    header_context = f"Form:{app.form_id}  Pack:{active_pack}"
    header_line = build_header_identity_line(
        APP_NAME,
        GLASS_CLERK_TUI_TITLE,
        GLASS_CLERK_TUI_VERSION,
        width,
        context_suffix=header_context,
    )
    _safe_addstr(stdscr, 0, 0, header_line, theme.header)

    tabs_text = " | ".join(
        [f"[{name}]" if idx == state.active_tab else name for idx, name in enumerate(TAB_LABELS)]
    )
    _safe_addstr(stdscr, 1, 0, tabs_text, theme.tabs)

    body_top = 2
    body_bottom = height - 1
    body_height = body_bottom - body_top
    divider_x = width // 2
    left_w = max(10, divider_x - 1)
    right_x = divider_x + 1
    right_w = max(10, width - right_x)

    for y in range(body_top, body_bottom):
        _safe_addstr(stdscr, y, divider_x, DIVIDER, theme.inactive)

    for idx, item in enumerate(MENU_ITEMS):
        y = body_top + idx
        if y >= body_bottom:
            break
        attr = theme.selected if idx == state.selected else theme.normal
        _safe_addstr(stdscr, y, 0, item.label[:left_w], attr)

    if state.active_tab == 0:
        pane_lines = _state_lines(app)
    else:
        pane_lines = state.output_lines or ["No command output yet. Select an action on the left and press Enter."]
    max_top = max(0, len(pane_lines) - body_height)
    state.output_top = min(max(0, state.output_top), max_top)
    visible = pane_lines[state.output_top : state.output_top + body_height]
    for i, line in enumerate(visible):
        y = body_top + i
        if y >= body_bottom:
            break
        _safe_addstr(stdscr, y, right_x, line[:right_w], theme.normal)

    footer = (
        "Up/Down move | Enter select | Tab switch pane | PgUp/PgDn scroll right pane | q quit"
    )
    _safe_addstr(stdscr, height - 1, 0, footer[: width - 1], theme.footer)
    stdscr.refresh()


def _curses_main(stdscr: Any, app: GlassClerkTerminal) -> int:
    curses.curs_set(0)
    stdscr.nodelay(False)
    stdscr.keypad(True)
    theme = _init_theme()
    state = TuiState(output_lines=["Welcome to Glass Clerk TUI."])

    while True:
        _draw_tui(stdscr, theme, app, state)
        key = stdscr.getch()

        if key in (ord("q"), ord("Q")):
            return 0
        if key in (curses.KEY_UP, ord("k")):
            state.selected = max(0, state.selected - 1)
            continue
        if key in (curses.KEY_DOWN, ord("j")):
            state.selected = min(len(MENU_ITEMS) - 1, state.selected + 1)
            continue
        if key in (curses.KEY_PPAGE,):
            state.output_top = max(0, state.output_top - 8)
            continue
        if key in (curses.KEY_NPAGE,):
            state.output_top += 8
            continue
        if key in (ord("\t"),):
            state.active_tab = (state.active_tab + 1) % len(TAB_LABELS)
            continue
        if key in (10, 13, curses.KEY_ENTER):
            selected = MENU_ITEMS[state.selected]
            should_quit = _menu_action(app, state, selected.key)
            state.output_top = 0
            if should_quit:
                return 0
            continue


def _run_curses_tui(app: GlassClerkTerminal) -> int:
    if curses is None:
        app.cmdloop()
        return 0
    try:
        return int(curses.wrapper(lambda stdscr: _curses_main(stdscr, app)))
    except Exception as exc:
        if isinstance(exc, curses.error):
            app.cmdloop()
            return 0
        raise
