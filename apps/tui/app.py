"""Interactive SENTINEL terminal workspace built with Textual.

Phase 6 hardened architecture:
- Single source of truth for scan summaries (never mixes scopes or counts).
- True Git index staged scanning via scan_git_index().
- Persistent HMAC key management (refuses silent overwrite of existing baselines).
- Persistent SQLite scan history (.sentinel/sentinel.db) shared with CLI and API.
- Background worker threads for scans, history loading, triage saves, and exports.
- Expanded Findings Inspector with filters, exposure classification, related
  findings, custom triage reasons, and dedicated deleted-in-history view.
- Path-traversal-safe report export and MarkupError-safe dynamic rendering.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import threading
from typing import Any

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, DataTable, Footer, Input, Static

from sentinel_detectors.rules import RuleRegistry
from sentinel_engine import SentinelScanner
from sentinel_git_analysis import (
    GitAnalysisError,
    analyze_git_history,
    enrich_findings_with_history,
    is_git_repository,
    scan_git_index,
    scope_label,
)
from sentinel_intelligence import (
    BaselineLoadError,
    BaselineStore,
    DocTopic,
    HistoryStoreError,
    ScanHistoryEntry,
    ScanHistoryStore,
    default_history_db_path,
    explain_finding_next_step,
    list_docs,
    search_docs,
    suggest_next_actions,
)
from sentinel_reporting import SupportedFormat, export_report
from sentinel_shared import (
    ExposureStatus,
    Finding,
    FindingStatus,
    FingerprintKeyError,
    FingerprintKeyManager,
    ScanResult,
    ScanScope,
    Severity,
    count_findings_by_severity,
    find_repo_state_dir,
    rebuild_scan_result,
)


_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_INVALID_FILENAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')

_SEVERITY_RICH_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold dark_orange",
    Severity.MEDIUM: "bold #9A6700",
    Severity.LOW: "#1B6E8C",
    Severity.INFORMATIONAL: "dim",
}

_EXPOSURE_LABELS = {
    ExposureStatus.CURRENT_ONLY: "working_tree",
    ExposureStatus.CURRENT_AND_HISTORICAL: "active+history",
    ExposureStatus.HISTORICAL_DELETED: "deleted from tree (IN HISTORY, NOT REVOKED)",
    ExposureStatus.REAPPEARED: "reappeared after removal",
    ExposureStatus.STAGED_INDEX: "staged in Git index",
    ExposureStatus.UNSTAGED_DIFF: "unstaged diff",
}

_COLOR_CSS = """
Screen {
    background: #F4F5F2;
    color: #1E2420;
}
.brand-bar {
    background: #1F5A46;
    color: #FFFFFF;
    text-style: bold;
    padding: 0 2;
    height: 1;
}
.panel {
    background: #FFFFFF;
    border: solid #D7DCD4;
    padding: 1 2;
    margin: 0 2 1 2;
}
.context-box {
    background: #FFFFFF;
    border-left: thick #1F5A46;
    border-top: solid #D7DCD4;
    border-right: solid #D7DCD4;
    border-bottom: solid #D7DCD4;
    padding: 1 2;
    margin: 1 2 1 2;
    color: #1E2420;
}
.title {
    text-style: bold;
    color: #1E2420;
}
.muted {
    color: #5E665F;
}
.accent {
    color: #1F5A46;
    text-style: bold;
}
.warning-box {
    background: #FFF9EB;
    border-left: thick #B54708;
    border-top: solid #F5D6A1;
    border-right: solid #F5D6A1;
    border-bottom: solid #F5D6A1;
    padding: 0 2;
    margin: 0 2 1 2;
    color: #7A2E0E;
}
.home-grid {
    height: auto;
    margin: 0 2 1 2;
}
.home-col-left {
    width: 1fr;
    background: #FFFFFF;
    border: solid #D7DCD4;
    padding: 1 2;
    margin-right: 1;
}
.home-col-right {
    width: 1fr;
    background: #FFFFFF;
    border: solid #D7DCD4;
    padding: 1 2;
}
.menu-row {
    margin: 0 2;
    height: auto;
}
.filter-row {
    margin: 0 2;
    height: auto;
}
.triage-row {
    margin: 0 2;
    height: auto;
}
.home-btn {
    width: 100%;
    margin: 0 0 1 0;
}
Button {
    margin: 0 1 1 0;
    background: #FFFFFF;
    color: #1E2420;
    border: solid #9AA89C;
    text-style: none;
}
Button:hover {
    background: #ECF2EE;
    border: solid #1F5A46;
}
Button:focus {
    text-style: bold;
    background: #E4EFE9;
    color: #163E30;
    border: solid #1F5A46;
}
Button.primary {
    background: #1F5A46;
    color: #FFFFFF;
    border: solid #1F5A46;
    text-style: bold;
}
Button.primary:hover {
    background: #184939;
    border: solid #184939;
}
Button.primary:focus {
    background: #133A2D;
    color: #FFFFFF;
    border: solid #0D271E;
    text-style: bold;
}
Button.danger {
    background: #FFFFFF;
    color: #B42318;
    border: solid #B42318;
}
Button.danger:focus {
    background: #FEE4E2;
    color: #912018;
    border: solid #912018;
    text-style: bold;
}
Button.active-filter {
    background: #1F5A46;
    color: #FFFFFF;
    border: solid #1F5A46;
    text-style: bold;
}
Button:disabled {
    background: #ECEEEB;
    color: #8A928B;
    border: solid #D2D7D0;
}
Button.danger:disabled {
    background: #F4F5F2;
    color: #9DA49E;
    border: solid #D2D7D0;
}
DataTable {
    background: #FFFFFF;
    color: #1E2420;
    border: solid #D7DCD4;
    margin: 0 2 1 2;
    height: 1fr;
    min-height: 6;
}
#history_table {
    height: 10;
}
#findings_table {
    height: 10;
}
#detail_scroll {
    height: 1fr;
    min-height: 9;
}
Input {
    background: #FFFFFF;
    color: #1E2420;
    border: solid #9AA89C;
    margin: 0 2 1 2;
}
Input:focus {
    border: solid #1F5A46;
}
ShortcutsModal {
    align: center middle;
    background: rgba(18, 24, 20, 0.55);
}
#shortcuts_dialog {
    width: 72;
    max-width: 92%;
    height: auto;
    max-height: 90%;
    background: #FFFFFF;
    border: thick #1F5A46;
    padding: 1 2;
}
#close_modal {
    margin-top: 1;
}
.compact-status {
    padding: 0 2;
    margin: 0 2 1 2;
    color: #1F5A46;
}

/* Phase 6E visual polish overrides */
Screen {
    background: #f5f7f6;
    scrollbar-background: #e6ece9;
    scrollbar-background-hover: #dce5e1;
    scrollbar-background-active: #dce5e1;
    scrollbar-color: #9cb3a8;
    scrollbar-color-hover: #1b5e43;
    scrollbar-color-active: #144732;
}
DataTable {
    scrollbar-background: #e6ece9;
    scrollbar-color: #9cb3a8;
    scrollbar-color-hover: #1b5e43;
}
DataTable > .datatable--cursor {
    background: #1b5e43;
    color: #ffffff;
    text-style: bold;
}
DataTable:focus > .datatable--cursor {
    background: #144732;
    color: #ffffff;
    text-style: bold;
}
DataTable > .datatable--hover {
    background: #e3efe9;
    color: #16241e;
}
HomeScreen .panel {
    padding: 0 2;
    margin: 0 1 1 1;
}
HomeScreen Button {
    height: 3;
    margin: 0;
}
ScanScreen #history_table {
    height: 7;
    max-height: 7;
}
ScanScreen #scan_status {
    padding: 0 2;
    margin: 0 1;
}
FindingsScreen #findings_table {
    height: 8;
    max-height: 8;
}
FindingsScreen #detail_scroll {
    height: 1fr;
    min-height: 9;
    padding: 0 2;
    scrollbar-background: #e6ece9;
    scrollbar-color: #9cb3a8;
    scrollbar-color-hover: #1b5e43;
}
FindingsScreen #finding_detail {
    height: auto;
}

/* Phase 7 responsive narrow-window rules */
HomeScreen.narrow .home-grid {
    layout: vertical;
    height: auto;
}
HomeScreen.narrow .home-col-left,
HomeScreen.narrow .home-col-right {
    width: 100%;
    height: auto;
}
HomeScreen.narrow .home-btn {
    height: 1;
    min-height: 1;
    border: none;
    padding: 0 2;
    margin: 0;
}
FindingsScreen .filter-row {
    height: auto;
    margin: 0 1;
}
FindingsScreen .filter-row Button {
    min-width: 6;
    padding: 0 1;
    margin: 0 1 0 0;
}
FindingsScreen .triage-row {
    height: auto;
    margin: 0 1;
}
FindingsScreen .triage-row Button {
    min-width: 6;
    padding: 0 1;
    margin: 0 1 0 0;
}
FindingsScreen #findings_table {
    height: 7;
    max-height: 7;
}
FindingsScreen #detail_scroll {
    height: 1fr;
    min-height: 7;
}
"""

_NO_COLOR_CSS = """
Screen {
    background: ansi_default;
    color: ansi_default;
}
.brand-bar {
    text-style: bold reverse;
    padding: 0 2;
    height: 1;
}
.panel, .context-box, .warning-box, .home-col-left, .home-col-right {
    border: solid ansi_default;
    padding: 1 2;
    margin: 0 2 1 2;
}
.title, .accent {
    text-style: bold;
}
.home-grid {
    height: auto;
    margin: 0 2 1 2;
}
.home-col-left {
    width: 1fr;
    margin-right: 1;
}
.home-col-right {
    width: 1fr;
}
.menu-row, .filter-row, .triage-row {
    margin: 0 2;
    height: auto;
}
.home-btn {
    width: 100%;
    margin: 0 0 1 0;
}
Button {
    margin: 0 1 1 0;
    border: solid ansi_default;
}
Button:focus, Button.primary, Button.active-filter {
    text-style: bold reverse;
}
Button:disabled {
    text-style: dim;
}
DataTable {
    border: solid ansi_default;
    margin: 0 2 1 2;
    height: 1fr;
    min-height: 6;
}
#history_table, #findings_table {
    height: 10;
}
#detail_scroll {
    height: 1fr;
    min-height: 9;
}
Input {
    border: solid ansi_default;
    margin: 0 2 1 2;
}
ShortcutsModal {
    align: center middle;
}
#shortcuts_dialog {
    width: 72;
    max-width: 92%;
    height: auto;
    border: thick ansi_default;
    padding: 1 2;
}
#close_modal {
    margin-top: 1;
}
.compact-status {
    padding: 0 2;
    margin: 0 2 1 2;
}
"""


def _no_color_enabled() -> bool:
    return bool(os.environ.get("NO_COLOR", "").strip())


def _plain(value: object) -> Text:
    """Wrap dynamic text safely so brackets in paths/snippets never raise MarkupError."""
    return Text(str(value))


def _styled_severity(severity: Severity) -> Text:
    label = severity.value.upper()
    if _no_color_enabled():
        return Text(f"[{label}]")
    style = _SEVERITY_RICH_STYLE.get(severity, "")
    return Text(label, style=style)


def _format_exposure_label(status: ExposureStatus) -> str:
    return _EXPOSURE_LABELS.get(status, status.value)


def _state_dir(repo_path: Path) -> Path:
    return find_repo_state_dir(repo_path)


def _prefs_path(repo_path: Path) -> Path:
    return _state_dir(repo_path) / "preferences.json"


def _load_prefs(base_dir: Path) -> dict[str, object]:
    p = _prefs_path(base_dir)
    if not p.exists():
        return {"onboarding_completed": False}
    try:
        loaded = json.loads(p.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {"onboarding_completed": False}
    except (OSError, json.JSONDecodeError):
        return {"onboarding_completed": False}


def _save_prefs(base_dir: Path, data: dict[str, object]) -> bool:
    p = _prefs_path(base_dir)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return True
    except OSError:
        return False


def sanitize_report_basename(raw_name: str) -> str:
    """Validate and sanitize a report filename stem against path traversal and OS rules."""
    cleaned = raw_name.strip()
    if not cleaned:
        return "sentinel-report"
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise ValueError(
            "Filename must not contain path separators ('/' or '\\') or '..'. "
            "Reports are always saved inside the target workspace directory."
        )
    if _INVALID_FILENAME_CHARS_RE.search(cleaned):
        raise ValueError(
            'Filename contains invalid characters (< > : " / \\ | ? * or control characters).'
        )
    if cleaned.endswith(".") or cleaned.endswith(" "):
        raise ValueError("Filename cannot end with a dot or space.")
    stem = cleaned.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise ValueError(f"Filename '{cleaned}' is a reserved Windows device name.")
    if len(cleaned) > 120:
        raise ValueError("Filename is too long (maximum 120 characters).")
    return cleaned


def _format_scan_summary_text(result: ScanResult, exposures: tuple[Any, ...]) -> str:
    s = result.summary
    counts = count_findings_by_severity(result.findings)
    deleted_hist = [
        e for e in exposures if getattr(e, "was_deleted", False) or not getattr(e, "in_working_tree", True)
    ]
    active_hist = len(exposures) - len(deleted_hist)
    status_word = "Cancelled" if result.cancelled else "Completed"
    lines = [
        f"Scan {result.scan_id}  |  Status: {status_word}  |  Scope: {scope_label(result.scope)}",
        f"Completed: {result.completed_at}",
        (
            f"Files scanned: {s.files_scanned} / {s.files_discovered}  |  "
            f"Skipped (bin/size/excl): {s.files_skipped_binary}/{s.files_skipped_size}/{s.files_skipped_excluded}  |  "
            f"Errors: {len(result.errors)}  |  Elapsed: {s.elapsed_seconds:.3f}s"
        ),
        (
            f"Findings: {len(result.findings)}  "
            f"(critical={counts.get('critical', 0)}, high={counts.get('high', 0)}, "
            f"medium={counts.get('medium', 0)}, low={counts.get('low', 0)})"
        ),
    ]
    if exposures:
        lines.append(
            f"Historical exposures: {len(exposures)} total  "
            f"(active-in-tree={active_hist}, deleted-in-history={len(deleted_hist)} — NOT revoked)"
        )
    elif result.scope in (ScanScope.FULL, ScanScope.HISTORY):
        lines.append("Historical exposures: 0 recorded in inspected commit history.")

    if deleted_hist:
        lines.append(
            "Note: Open Findings Inspector -> 'Historical Deleted' tab to review "
            "deleted secrets still present in Git history (Revocation: UNVERIFIED)."
        )

    next_actions = suggest_next_actions(result)[:3]
    if next_actions:
        lines.append("")
        lines.append("Suggested next steps:")
        for action in next_actions:
            lines.append(f"  - {action.label}: {action.command}")
    return "\n".join(lines)


def _exposure_key(exp: Any) -> str:
    return str(getattr(exp, "fingerprint", ""))


def _is_deleted_exposure(exp: Any) -> bool:
    return bool(getattr(exp, "was_deleted", False)) or not bool(getattr(exp, "in_working_tree", True))


def _safe_call_from_thread(app: App[None], callback, *args, **kwargs) -> None:
    try:
        app.call_from_thread(callback, *args, **kwargs)
    except (RuntimeError, NoMatches):
        # Screen/app closed while background task was finishing.
        return


@dataclass
class WorkspaceState:
    repo_path: Path
    latest_result: ScanResult | None = None
    exposures: tuple[Any, ...] = ()
    show_technical_details: bool = False


class ShortcutsModal(ModalScreen[None]):
    """Centered global keyboard shortcut reference bound to '?'."""

    BINDINGS = [Binding("escape", "dismiss", "Close"), Binding("q", "dismiss", "Close")]

    def compose(self) -> ComposeResult:
        with Vertical(id="shortcuts_dialog"):
            yield Static("GLOBAL KEYBOARD SHORTCUTS", classes="accent")
            yield Static(
                "\n"
                "  s         Open Scan Repository & History\n"
                "  f         Open Findings Inspector\n"
                "  d         Open Built-in Documentation\n"
                "  r         Open Rules Explorer\n"
                "  e         Export Redacted Report\n"
                "  o         Open/restart First-Run Onboarding\n"
                "  t         Toggle technical detail view (in Findings)\n"
                "  ?         Show this shortcut reference\n"
                "  Esc       Go back to previous screen\n"
                "  q         Quit SENTINEL\n",
                markup=False,
            )
            yield Button("Close (Esc)", id="close_modal", classes="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss()


class OnboardingScreen(Screen[None]):
    """Optional, skippable 6-step guided onboarding walkthrough."""

    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("question_mark", "app.show_shortcuts", "Shortcuts"),
    ]

    STEPS: tuple[tuple[str, str, str], ...] = (
        (
            "1 / 6 — Repository Selection",
            "Pick the local repository you want SENTINEL to inspect. Everything runs locally on your machine — source code is never uploaded.",
            "CLI equivalent: sentinel scan <path>",
        ),
        (
            "2 / 6 — Working-Tree & Staged Index Scans",
            "Scan active files or inspect exact staged blobs in the Git index before committing (including multiline keys and Python AST checks).",
            "CLI equivalent: sentinel scan .  |  sentinel scan . --staged",
        ),
        (
            "3 / 6 — Understanding Findings",
            "SENTINEL separates Detection Confidence (evidence strength) from Security Severity (potential impact). Offline scans keep revocation status UNVERIFIED.",
            "CLI equivalent: sentinel docs detection_confidence",
        ),
        (
            "4 / 6 — Investigating Detection Evidence",
            "Every finding shows its detection signals (signature, entropy, context, AST), related findings sharing the same HMAC fingerprint, and next safe steps.",
            "CLI equivalent: sentinel rules list",
        ),
        (
            "5 / 6 — Git History Analysis",
            "Deleting a secret from source code does NOT revoke it or remove it from old commits. History scans separate active exposures from deleted historical ones.",
            "CLI equivalent: sentinel scan . --history",
        ),
        (
            "6 / 6 — Persistent Baselines & History",
            "SENTINEL stores scan history in .sentinel/sentinel.db and triage decisions in .sentinel/baseline.json using a persistent 256-bit HMAC key (never raw secrets).",
            "CLI equivalent: sentinel baseline create .",
        ),
    )

    def __init__(self) -> None:
        super().__init__()
        self._step = 0

    def compose(self) -> ComposeResult:
        yield Static("SENTINEL  |  First-Run Onboarding (skippable anytime)", classes="brand-bar")
        with VerticalScroll():
            with Vertical(classes="panel"):
                yield Static("", id="onb_title", classes="title", markup=False)
                yield Static("", id="onb_body", markup=False)
                yield Static("", id="onb_cli", classes="muted", markup=False)
                with Horizontal(classes="menu-row"):
                    yield Button("Back", id="onb_prev")
                    yield Button("Next", id="onb_next", classes="primary")
                    yield Button("Skip & Open Home", id="onb_skip")
        yield Footer()

    def on_mount(self) -> None:
        self._render_step()

    def _render_step(self) -> None:
        title, body, cli = self.STEPS[self._step]
        self.query_one("#onb_title", Static).update(_plain(title))
        self.query_one("#onb_body", Static).update(_plain(f"\n{body}\n"))
        self.query_one("#onb_cli", Static).update(_plain(cli))
        self.query_one("#onb_prev", Button).disabled = self._step == 0
        self.query_one("#onb_next", Button).label = (
            "Finish & Go to Scan" if self._step == len(self.STEPS) - 1 else "Next"
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "onb_prev" and self._step > 0:
            self._step -= 1
            self._render_step()
        elif event.button.id == "onb_next":
            if self._step < len(self.STEPS) - 1:
                self._step += 1
                self._render_step()
            else:
                self._mark_done()
                self.app.pop_screen()
                self.app.push_screen(ScanScreen())
        elif event.button.id == "onb_skip":
            self._mark_done()
            self.app.pop_screen()

    def _mark_done(self) -> None:
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        prefs = _load_prefs(state.repo_path)
        prefs["onboarding_completed"] = True
        _save_prefs(state.repo_path, prefs)


class ScanScreen(Screen[None]):
    """Run async working-tree, staged-index, or Git-history scans with persistent history."""

    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("question_mark", "app.show_shortcuts", "Shortcuts"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._cancel_event: threading.Event | None = None
        self._scanning = False
        self._history_entries: list[ScanHistoryEntry] = []
        self._selected_history_id: str | None = None

    def compose(self) -> ComposeResult:
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        yield Static("SENTINEL  |  Scan Repository & Persistent History", classes="brand-bar")
        yield Static(
            "Purpose: Inspect working tree, exact Git index blobs, or full commit history locally.\n"
            "CLI equivalents: sentinel scan .  |  sentinel scan . --staged  |  sentinel scan . --history",
            classes="context-box",
            markup=False,
        )
        yield Input(value=str(state.repo_path), placeholder="Repository path", id="repo_input")
        with Horizontal(classes="menu-row"):
            yield Button("Scan Working Tree", id="run_wt", classes="primary")
            yield Button("Scan Staged Index", id="run_staged")
            yield Button("Scan With Git History", id="run_history")
            yield Button("Cancel Scan", id="cancel_scan", classes="danger", disabled=True)
        yield Static(
            "Ready. Choose a scan scope above or load a previous scan from history below.",
            id="scan_status",
            classes="panel",
            markup=False,
        )
        yield Static("RECENT PERSISTED SCANS (.sentinel/sentinel.db)", classes="compact-status")
        yield DataTable(id="history_table", cursor_type="row")
        with Horizontal(classes="menu-row"):
            yield Button("Load Selected Scan", id="load_history")
            yield Button("Refresh History", id="refresh_history")
            yield Button("Inspect Findings", id="open_findings")
            yield Button("Export Report", id="open_report")
            yield Button("Back Home", id="go_back")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#history_table", DataTable)
        table.add_columns(
            "Scan ID",
            "Scope",
            "Timestamp",
            "Files",
            "Findings",
            "Crit/High",
            "Hist. Exp.",
            "Status",
        )
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        if state.latest_result is not None:
            self._set_status(_format_scan_summary_text(state.latest_result, state.exposures))
        self._load_history_async(state.repo_path)

    def _set_status(self, message: str) -> None:
        try:
            self.query_one("#scan_status", Static).update(_plain(message))
        except NoMatches:
            pass

    def _set_scanning_ui(self, scanning: bool) -> None:
        self._scanning = scanning
        for btn_id in ("run_wt", "run_staged", "run_history", "load_history", "refresh_history"):
            try:
                self.query_one(f"#{btn_id}", Button).disabled = scanning
            except NoMatches:
                pass
        try:
            self.query_one("#repo_input", Input).disabled = scanning
        except NoMatches:
            pass
        try:
            self.query_one("#cancel_scan", Button).disabled = not scanning
        except NoMatches:
            pass

    def _load_history_async(self, target: Path) -> None:
        def worker() -> None:
            try:
                db_path = default_history_db_path(target)
                if not db_path.exists():
                    _safe_call_from_thread(self.app, self._render_history, [])
                    return
                store = ScanHistoryStore(db_path)
                entries = store.list_scans(limit=30)
                _safe_call_from_thread(self.app, self._render_history, entries)
            except HistoryStoreError as exc:
                _safe_call_from_thread(
                    self.app,
                    self._set_status,
                    f"History load warning: {exc}",
                )

        threading.Thread(target=worker, daemon=True).start()

    def _render_history(self, entries: list[ScanHistoryEntry]) -> None:
        self._history_entries = entries
        try:
            table = self.query_one("#history_table", DataTable)
        except NoMatches:
            return
        table.clear()
        self._selected_history_id = None
        for entry in entries:
            sev = entry.findings_by_severity
            urgent = sev.get("critical", 0) + sev.get("high", 0)
            ts = entry.completed_at[:19].replace("T", " ")
            table.add_row(
                _plain(entry.scan_id),
                _plain(entry.scope.value),
                _plain(ts),
                _plain(str(entry.files_scanned)),
                _plain(str(entry.findings_count)),
                _plain(str(urgent)),
                _plain(str(entry.exposures_count)),
                _plain(entry.status),
                key=entry.scan_id,
            )
        if entries:
            self._selected_history_id = entries[0].scan_id
        try:
            self.query_one("#load_history", Button).disabled = self._scanning or not entries
        except NoMatches:
            pass

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "history_table" and event.row_key.value is not None:
            self._selected_history_id = str(event.row_key.value)

    def _load_selected_history_scan(self) -> None:
        if self._scanning or not self._selected_history_id:
            return
        scan_id = self._selected_history_id
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        self._set_status(f"Loading scan {scan_id} from persistent history...")

        def worker() -> None:
            try:
                store = ScanHistoryStore(default_history_db_path(state.repo_path))
                result, exposures = store.load_scan(scan_id)
                state.latest_result = result
                state.exposures = exposures
                summary_text = (
                    "Loaded from persistent history (.sentinel/sentinel.db)\n"
                    + _format_scan_summary_text(result, exposures)
                )
                _safe_call_from_thread(self.app, self._set_status, summary_text)
            except HistoryStoreError as exc:
                _safe_call_from_thread(self.app, self._set_status, f"History load error: {exc}")

        threading.Thread(target=worker, daemon=True).start()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "go_back":
            self.app.pop_screen()
        elif bid == "open_findings":
            self.app.push_screen(FindingsScreen())
        elif bid == "open_report":
            self.app.push_screen(ReportScreen())
        elif bid == "refresh_history":
            state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
            self._load_history_async(state.repo_path)
        elif bid == "load_history":
            self._load_selected_history_scan()
        elif bid == "cancel_scan":
            if self._cancel_event is not None and self._scanning:
                self._cancel_event.set()
                self._set_status("Cancellation requested — stopping safely after current item...")
        elif bid in ("run_wt", "run_staged", "run_history"):
            if self._scanning:
                return
            raw = self.query_one("#repo_input", Input).value.strip() or "."
            target = Path(raw).resolve()
            if not target.exists():
                self._set_status(f"Error: path does not exist: {target}")
                return
            self.app.workspace.repo_path = target  # type: ignore[attr-defined]
            self._start_scan(target, bid)

    def _start_scan(self, target: Path, mode: str) -> None:
        cancel = threading.Event()
        self._cancel_event = cancel
        self._set_scanning_ui(True)
        mode_labels = {
            "run_wt": "working tree",
            "run_staged": "staged Git index",
            "run_history": "working tree + Git history",
        }
        self._set_status(f"Starting {mode_labels.get(mode, mode)} scan on {target} ...")

        def worker() -> None:
            try:
                state_dir = _state_dir(target)
                key_mgr = FingerprintKeyManager.load_or_create(state_dir, allow_create=True)
                scanner = SentinelScanner(key_manager=key_mgr)

                exposures: tuple[Any, ...] = ()

                if mode == "run_staged":
                    def on_idx_progress(idx: int, total: int, rel: str) -> None:
                        if idx == 1 or idx == total or idx % 10 == 0:
                            _safe_call_from_thread(
                                self.app,
                                self._set_status,
                                f"Scanning staged Git index ({idx}/{total}): {rel}",
                            )

                    result = scan_git_index(
                        scanner,
                        target,
                        cancel_event=cancel,
                        progress_callback=on_idx_progress,
                    )
                else:
                    scope = ScanScope.FULL if mode == "run_history" else ScanScope.WORKING_TREE

                    def on_progress(idx: int, total: int, rel: str) -> None:
                        if idx == 1 or idx == total or idx % 15 == 0:
                            _safe_call_from_thread(
                                self.app,
                                self._set_status,
                                f"Scanning working tree ({idx}/{total}): {rel}",
                            )

                    result = scanner.scan_path(
                        target,
                        scope=scope,
                        cancel_event=cancel,
                        progress_callback=on_progress,
                    )
                    if mode == "run_history" and not cancel.is_set():
                        def on_hist_progress(count: int, short_hash: str) -> None:
                            if count == 1 or count % 20 == 0:
                                _safe_call_from_thread(
                                    self.app,
                                    self._set_status,
                                    f"Inspecting Git history (commit {count}: {short_hash})...",
                                )

                        hist = analyze_git_history(
                            scanner,
                            target,
                            working_tree_fingerprints={f.fingerprint for f in result.findings},
                            cancel_event=cancel,
                            progress_callback=on_hist_progress,
                        )
                        exposures = hist.exposures
                        enriched = enrich_findings_with_history(result.findings, exposures)
                        result = rebuild_scan_result(
                            result,
                            findings=enriched,
                            cancelled=result.cancelled or hist.cancelled,
                        )

                # Apply saved baseline statuses cleanly without losing summary integrity.
                bpath = state_dir / "baseline.json"
                if bpath.exists():
                    bstore = BaselineStore.load(bpath)
                    applied, _ = bstore.apply_to_findings(result.findings)
                    result = rebuild_scan_result(result, findings=applied)

                # Persist scan and exposures to SQLite so history survives restarts.
                history_note = ""
                try:
                    hstore = ScanHistoryStore(default_history_db_path(target))
                    hstore.save_scan(result, exposures=exposures)
                    entries = hstore.list_scans(limit=30)
                    _safe_call_from_thread(self.app, self._render_history, entries)
                except HistoryStoreError as exc:
                    history_note = f"\n\nHistory save warning: {exc}"

                state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
                state.latest_result = result
                state.exposures = exposures
                _safe_call_from_thread(
                    self.app,
                    self._set_status,
                    _format_scan_summary_text(result, exposures) + history_note,
                )
            except (FingerprintKeyError, BaselineLoadError, GitAnalysisError, OSError, ValueError) as exc:
                _safe_call_from_thread(self.app, self._set_status, f"Scan error: {exc}")
            finally:
                self._cancel_event = None
                _safe_call_from_thread(self.app, self._set_scanning_ui, False)

        threading.Thread(target=worker, daemon=True).start()


class FindingsScreen(Screen[None]):
    """Investigate findings, historical exposures, evidence, and triage decisions."""

    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("t", "toggle_tech", "Tech Details"),
        Binding("question_mark", "app.show_shortcuts", "Shortcuts"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._selected: Finding | None = None
        self._selected_exposure: Any | None = None
        self._filtered_findings: list[Finding] = []
        self._filtered_exposures: list[Any] = []
        self._search_query = ""
        self._severity_filter = "all"
        self._view_mode = "findings"  # "findings" | "deleted_history"
        self._exposure_filter = "all"  # "all" | "active" | "suppressed"
        self._saving_triage = False

    def compose(self) -> ComposeResult:
        yield Static("SENTINEL  |  Findings & Exposure Inspector", classes="brand-bar")
        yield Input(
            placeholder="Filter by ID, rule, title, file path, provider, or redacted value...",
            id="finding_search",
        )
        with Horizontal(classes="filter-row"):
            yield Button("Findings", id="tab_findings", classes="active-filter")
            yield Button("Historical Deleted", id="tab_exposures")
            yield Button("Hide Suppressed", id="exp_toggle_sup")
        with Horizontal(classes="filter-row"):
            yield Button("All", id="sev_all", classes="active-filter")
            yield Button("Critical", id="sev_critical")
            yield Button("High", id="sev_high")
            yield Button("Medium", id="sev_medium")
            yield Button("Low", id="sev_low")
        yield DataTable(id="findings_table", cursor_type="row")
        with VerticalScroll(classes="panel", id="detail_scroll"):
            yield Static(
                "Run a scan or load one from Scan History to inspect findings.",
                id="finding_detail",
                markup=False,
            )
        yield Input(
            placeholder="Triage reason (required for False Positive / Accepted Risk / Resolved)...",
            id="triage_reason",
        )
        with Horizontal(classes="triage-row"):
            yield Button("Confirm", id="mark_confirmed")
            yield Button("False Pos.", id="mark_fp")
            yield Button("Accept Risk", id="mark_ar")
            yield Button("Resolved", id="mark_resolved")
            yield Button("Details (t)", id="toggle_tech")
            yield Button("Back", id="go_back")
        yield Static("", id="triage_status", classes="compact-status", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self._rebuild_columns()
        self._populate()

    def _rebuild_columns(self) -> None:
        table = self.query_one("#findings_table", DataTable)
        table.clear(columns=True)
        if self._view_mode == "deleted_history":
            table.add_columns(
                "Rule ID",
                "Lifecycle",
                "First Commit",
                "Latest Commit",
                "Reappeared",
                "Paths",
            )
        else:
            table.add_columns(
                "ID",
                "Severity",
                "Conf.",
                "Exposure",
                "Title",
                "Location",
                "Status",
            )

    def _update_filter_buttons(self) -> None:
        self.query_one("#tab_findings", Button).set_class(
            self._view_mode == "findings", "active-filter"
        )
        self.query_one("#tab_exposures", Button).set_class(
            self._view_mode == "deleted_history", "active-filter"
        )
        for key in ("all", "critical", "high", "medium", "low"):
            self.query_one(f"#sev_{key}", Button).set_class(
                self._severity_filter == key, "active-filter"
            )
        sup_btn = self.query_one("#exp_toggle_sup", Button)
        sup_btn.set_class(self._exposure_filter == "active", "active-filter")
        sup_btn.label = "Showing Active Only" if self._exposure_filter == "active" else "Hide Suppressed"

    def _populate(self) -> None:
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        table = self.query_one("#findings_table", DataTable)
        table.clear()
        self._selected = None
        self._selected_exposure = None
        q = self._search_query.strip().lower()

        if self._view_mode == "deleted_history":
            deleted = [e for e in state.exposures if _is_deleted_exposure(e)]
            if q:
                deleted = [
                    e
                    for e in deleted
                    if q in str(getattr(e, "rule_id", "")).lower()
                    or q in str(getattr(e, "first_seen_commit", "")).lower()
                    or q in str(getattr(e, "latest_seen_commit", "")).lower()
                    or q in " ".join(getattr(e, "file_paths", ())).lower()
                    or q in str(getattr(e, "exposure_note", "")).lower()
                ]
            self._filtered_exposures = deleted
            for idx, exp in enumerate(deleted):
                status_text = (
                    "reappeared"
                    if getattr(exp, "reappeared", False)
                    else "deleted (NOT revoked)"
                )
                table.add_row(
                    _plain(getattr(exp, "rule_id", "")),
                    _plain(status_text),
                    _plain(getattr(exp, "first_seen_commit", "")),
                    _plain(getattr(exp, "latest_seen_commit", "")),
                    _plain("yes" if getattr(exp, "reappeared", False) else "no"),
                    _plain(", ".join(getattr(exp, "file_paths", ()))),
                    key=str(idx),
                )
            if deleted:
                self._selected_exposure = deleted[0]
                self._render_exposure_detail()
            else:
                self.query_one("#finding_detail", Static).update(
                    _plain(
                        "No deleted historical exposures recorded for the loaded scan.\n"
                        "Run 'Scan With Git History' to detect secrets removed from working tree "
                        "but still retained in Git commits."
                    )
                )
            self._set_triage_buttons_enabled(False)
            return

        result = state.latest_result
        if not result or not result.findings:
            self._filtered_findings = []
            self.query_one("#finding_detail", Static).update(
                _plain(
                    "No active findings loaded for this scan.\n"
                    "Open Scan Repository to scan a project or load a past scan from history."
                )
            )
            self._set_triage_buttons_enabled(False)
            return

        items = list(result.findings)
        if self._severity_filter != "all":
            items = [f for f in items if f.severity.value == self._severity_filter]
        if self._exposure_filter == "active":
            items = [f for f in items if not f.suppressed]
        if q:
            items = [
                f
                for f in items
                if q in f.finding_id.lower()
                or q in f.rule_id.lower()
                or q in f.title.lower()
                or q in f.provider.lower()
                or q in f.location.file_path.lower()
                or q in f.redacted_value.lower()
                or q in f.status.value.lower()
            ]
        self._filtered_findings = items

        for idx, f in enumerate(items):
            table.add_row(
                _plain(f.finding_id),
                _styled_severity(f.severity),
                _plain(f.confidence.value),
                _plain(_format_exposure_label(f.effective_exposure_status())),
                _plain(f.title),
                _plain(f"{f.location.file_path}:{f.location.line_number}"),
                _plain(f.status.value),
                key=str(idx),
            )

        if items:
            self._selected = items[0]
            self._render_finding_detail()
            self._set_triage_buttons_enabled(not self._saving_triage)
        else:
            self.query_one("#finding_detail", Static).update(
                _plain("No findings match the current search/filter criteria.")
            )
            self._set_triage_buttons_enabled(False)

    def _set_triage_buttons_enabled(self, enabled: bool) -> None:
        for btn_id in ("mark_confirmed", "mark_fp", "mark_ar", "mark_resolved"):
            try:
                self.query_one(f"#{btn_id}", Button).disabled = not enabled
            except NoMatches:
                pass

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "finding_search":
            self._search_query = event.value
            self._populate()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is None:
            return
        try:
            idx = int(str(event.row_key.value))
        except ValueError:
            return
        if self._view_mode == "deleted_history":
            if 0 <= idx < len(self._filtered_exposures):
                self._selected_exposure = self._filtered_exposures[idx]
                self._render_exposure_detail()
        else:
            if 0 <= idx < len(self._filtered_findings):
                self._selected = self._filtered_findings[idx]
                self._render_finding_detail()

    def action_toggle_tech(self) -> None:
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        state.show_technical_details = not state.show_technical_details
        if self._view_mode == "deleted_history":
            self._render_exposure_detail()
        else:
            self._render_finding_detail()

    def _render_exposure_detail(self) -> None:
        exp = self._selected_exposure
        if exp is None:
            return
        commits = getattr(exp, "affected_commits", ())
        commit_lines: list[str] = []
        for c in commits[:10]:
            if hasattr(c, "to_dict"):
                cd = c.to_dict()
            elif isinstance(c, dict):
                cd = c
            else:
                cd = {}
            commit_lines.append(
                f"  - {cd.get('short_hash', '?')} [{cd.get('change_type', '?')}] "
                f"{str(cd.get('author_date', ''))[:10]}  {cd.get('author_name', '')}: "
                f"{cd.get('subject', '')}"
            )
        if len(commits) > 10:
            commit_lines.append(f"  ... ({len(commits) - 10} additional commit events)")
        branches = ", ".join(getattr(exp, "affected_branches", ())) or "unknown"
        paths = ", ".join(getattr(exp, "file_paths", ())) or "unknown"
        text = (
            f"DELETED HISTORICAL EXPOSURE  |  Rule: {getattr(exp, 'rule_id', '')}\n"
            f"Lifecycle: {'REAPPEARED AFTER REMOVAL' if getattr(exp, 'reappeared', False) else 'DELETED FROM WORKING TREE — STILL IN GIT HISTORY'}\n"
            f"Revocation status: UNVERIFIED (deletion does NOT revoke a credential)\n"
            f"First seen: {getattr(exp, 'first_seen_commit', 'n/a')} "
            f"({getattr(exp, 'first_seen_date', 'n/a')}) by {getattr(exp, 'first_seen_author', 'n/a')}\n"
            f"Latest seen: {getattr(exp, 'latest_seen_commit', 'n/a')} "
            f"({getattr(exp, 'latest_seen_date', 'n/a')})\n"
            f"Affected branches: {branches}\n"
            f"Paths seen: {paths}\n\n"
            f"Guidance:\n{getattr(exp, 'exposure_note', '')}\n\n"
            f"Commit timeline:\n" + ("\n".join(commit_lines) if commit_lines else "  (none)")
        )
        if self.app.workspace.show_technical_details:  # type: ignore[attr-defined]
            text += f"\n\n--- Technical Details ---\nHMAC Fingerprint: {getattr(exp, 'fingerprint', '')}"
        self.query_one("#finding_detail", Static).update(_plain(text))

    def _render_finding_detail(self) -> None:
        f = self._selected
        if f is None:
            return
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        tech = state.show_technical_details
        exp_status = f.effective_exposure_status()

        signals_lines = [
            f"  - [{s.method.value}] {s.label} (weight={s.weight:.2f}): {s.detail}"
            for s in f.signals
        ]
        methods_summary = ", ".join(sorted({s.method.value for s in f.signals})) or "none"

        related: list[str] = []
        if state.latest_result is not None:
            for other in state.latest_result.findings:
                if other.finding_id != f.finding_id and other.fingerprint == f.fingerprint:
                    related.append(
                        f"{other.finding_id} @ {other.location.file_path}:{other.location.line_number}"
                    )

        matching_exp = next(
            (e for e in state.exposures if _exposure_key(e) == f.fingerprint),
            None,
        )
        exp_lines: list[str] = [
            f"Exposure status: {_format_exposure_label(exp_status)}",
            f"Revocation status: {f.verification_status.value.upper()} (offline local scan — verify at provider)",
        ]
        if matching_exp is not None:
            exp_lines.append(
                f"First seen: {getattr(matching_exp, 'first_seen_commit', 'n/a')} "
                f"({getattr(matching_exp, 'first_seen_date', 'n/a')})  |  "
                f"Latest seen: {getattr(matching_exp, 'latest_seen_commit', 'n/a')}"
            )
            branches = ", ".join(getattr(matching_exp, "affected_branches", ()))
            if branches:
                exp_lines.append(f"Affected branches: {branches}")
            exp_lines.append(f"History note: {getattr(matching_exp, 'exposure_note', '')}")
        elif f.first_seen_commit or f.latest_seen_commit:
            exp_lines.append(
                f"First seen commit: {f.first_seen_commit or 'n/a'}  |  "
                f"Latest seen commit: {f.latest_seen_commit or 'n/a'}"
            )

        text = (
            f"{f.finding_id} — {f.title}\n"
            f"Location: {f.location.file_path}:{f.location.line_number}:{f.location.column_start}"
            + (f"  (variable: {f.location.variable_name})" if f.location.variable_name else "")
            + "\n"
            f"Severity: {f.severity.value.upper()}  |  "
            f"Confidence: {f.confidence.value} ({f.confidence_score:.2f} heuristic)  |  "
            f"Status: {f.status.value}\n"
            f"Detection methods: {methods_summary}  |  Redacted value: {f.redacted_value}\n"
            f"Snippet (redacted): {f.location.context_snippet}\n\n"
            + "\n".join(exp_lines)
            + "\n\n"
            f"Why flagged:\n{f.explanation}\n"
            + ("\n".join(signals_lines) if signals_lines else "  (no signal breakdown recorded)")
            + "\n\n"
            f"Next safe step: {explain_finding_next_step(f)}\n"
            f"Remediation: {f.remediation}"
        )
        if f.suppression_reason:
            text += f"\n\nReview / suppression reason: {f.suppression_reason}"
        if related:
            preview = ", ".join(related[:5])
            extra = f" (+{len(related) - 5} more)" if len(related) > 5 else ""
            text += f"\n\nRelated findings sharing same HMAC fingerprint ({len(related)}): {preview}{extra}"

        if tech:
            text += (
                "\n\n--- Technical Details (progressive disclosure) ---\n"
                f"Rule ID: {f.rule_id}  |  Provider: {f.provider}  |  Category: {f.category}\n"
                f"Heuristic score: {f.confidence_score:.3f} (not a calibrated probability)\n"
                f"HMAC Fingerprint: {f.fingerprint}\n"
                f"In working tree: {f.in_working_tree}  |  Suppressed: {f.suppressed}\n"
                f"Column range: {f.location.column_start}..{f.location.column_end}"
            )
            if matching_exp is not None:
                commits = getattr(matching_exp, "affected_commits", ())
                text += f"\nHistory events ({len(commits)}):"
                for c in commits[:8]:
                    cd = c.to_dict() if hasattr(c, "to_dict") else c
                    text += (
                        f"\n  - {cd.get('short_hash', '?')} [{cd.get('change_type', '?')}] "
                        f"{str(cd.get('author_date', ''))[:10]}: {cd.get('subject', '')}"
                    )
        self.query_one("#finding_detail", Static).update(_plain(text))

    def _set_triage_status(self, message: str) -> None:
        try:
            self.query_one("#triage_status", Static).update(_plain(message))
        except NoMatches:
            pass

    def _record_status(self, status: FindingStatus) -> None:
        if self._selected is None or self._saving_triage:
            return
        reason = self.query_one("#triage_reason", Input).value.strip()
        if status in (
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.ACCEPTED_RISK,
            FindingStatus.RESOLVED,
        ) and not reason:
            self._set_triage_status(
                f"Please enter a written reason before marking as {status.value}."
            )
            self.query_one("#triage_reason", Input).focus()
            return
        if not reason:
            reason = f"Marked {status.value} in SENTINEL Findings Inspector."

        target_finding = self._selected
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        self._saving_triage = True
        self._set_triage_buttons_enabled(False)
        self._set_triage_status(f"Saving {status.value} decision for {target_finding.finding_id}...")

        def worker() -> None:
            try:
                state_dir = _state_dir(state.repo_path)
                bpath = state_dir / "baseline.json"
                store = BaselineStore.load(bpath)
                store.record_decision(target_finding, status, reason, reviewed_by="tui-user")
                store.save(bpath)

                db_note = ""
                if state.latest_result is not None:
                    applied, _ = store.apply_to_findings(state.latest_result.findings)
                    state.latest_result = rebuild_scan_result(
                        state.latest_result, findings=applied
                    )
                    try:
                        hstore = ScanHistoryStore(default_history_db_path(state.repo_path))
                        hstore.update_finding_status(
                            state.latest_result.scan_id,
                            target_finding.finding_id,
                            status,
                            reason,
                            reviewed_by="tui-user",
                            propagate_fingerprint=True,
                        )
                    except HistoryStoreError as exc:
                        db_note = f" (SQLite sync warning: {exc})"

                def refresh_ui() -> None:
                    self._saving_triage = False
                    self.query_one("#triage_reason", Input).value = ""
                    self._populate()
                    self._set_triage_status(
                        f"Saved {status.value} for {target_finding.finding_id}{db_note}."
                    )

                _safe_call_from_thread(self.app, refresh_ui)
            except (BaselineLoadError, OSError, ValueError) as exc:
                def show_err() -> None:
                    self._saving_triage = False
                    self._set_triage_buttons_enabled(self._selected is not None)
                    self._set_triage_status(f"Could not save triage decision: {exc}")

                _safe_call_from_thread(self.app, show_err)

        threading.Thread(target=worker, daemon=True).start()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "go_back":
            self.app.pop_screen()
        elif bid == "toggle_tech":
            self.action_toggle_tech()
        elif bid == "tab_findings":
            if self._view_mode != "findings":
                self._view_mode = "findings"
                self._rebuild_columns()
                self._update_filter_buttons()
                self._populate()
        elif bid == "tab_exposures":
            if self._view_mode != "deleted_history":
                self._view_mode = "deleted_history"
                self._rebuild_columns()
                self._update_filter_buttons()
                self._populate()
        elif bid.startswith("sev_"):
            self._severity_filter = bid[4:]
            self._update_filter_buttons()
            self._populate()
        elif bid == "exp_toggle_sup":
            self._exposure_filter = "all" if self._exposure_filter == "active" else "active"
            self._update_filter_buttons()
            self._populate()
        elif bid == "mark_confirmed":
            self._record_status(FindingStatus.CONFIRMED)
        elif bid == "mark_fp":
            self._record_status(FindingStatus.FALSE_POSITIVE)
        elif bid == "mark_ar":
            self._record_status(FindingStatus.ACCEPTED_RISK)
        elif bid == "mark_resolved":
            self._record_status(FindingStatus.RESOLVED)


class DocsScreen(Screen[None]):
    """Live searchable built-in documentation and security concepts."""

    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("question_mark", "app.show_shortcuts", "Shortcuts"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._topics: list[DocTopic] = list_docs()

    def compose(self) -> ComposeResult:
        yield Static("SENTINEL  |  Built-in Documentation & Concepts", classes="brand-bar")
        yield Static(
            "Purpose: Learn security terminology, scanning workflows, and troubleshooting locally.\n"
            "CLI equivalent: sentinel docs <keywords>",
            classes="context-box",
            markup=False,
        )
        yield Input(placeholder="Search docs (e.g. entropy, rotation, baseline, sarif)...", id="doc_search")
        yield DataTable(id="docs_table", cursor_type="row")
        with VerticalScroll(classes="panel"):
            yield Static("Select a topic above to read the explanation.", id="doc_body", markup=False)
        with Horizontal(classes="menu-row"):
            yield Button("Back", id="go_back")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#docs_table", DataTable)
        table.add_columns("Topic ID", "Category", "Title", "Summary")
        self._fill(self._topics)

    def _fill(self, topics: list[DocTopic]) -> None:
        self._topics = topics
        table = self.query_one("#docs_table", DataTable)
        table.clear()
        for idx, t in enumerate(topics):
            table.add_row(
                _plain(t.topic_id),
                _plain(t.category),
                _plain(t.title),
                _plain(t.summary),
                key=str(idx),
            )
        if topics:
            self._show(topics[0])
        else:
            self.query_one("#doc_body", Static).update(_plain("No matching documentation topics."))

    def _show(self, topic: DocTopic) -> None:
        examples = "\n".join(f"  {ex}" for ex in topic.cli_examples)
        self.query_one("#doc_body", Static).update(
            _plain(
                f"{topic.title} [{topic.category}]\n\n"
                f"{topic.body}\n\n"
                f"Why it matters:\n{topic.why_it_matters}\n\n"
                f"CLI examples:\n{examples}\n\n"
                f"Related: {', '.join(topic.related_topics)}"
            )
        )

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "doc_search":
            self._fill(search_docs(event.value))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is None:
            return
        try:
            idx = int(str(event.row_key.value))
        except ValueError:
            return
        if 0 <= idx < len(self._topics):
            self._show(self._topics[idx])

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "go_back":
            self.app.pop_screen()


class RulesScreen(Screen[None]):
    """Browse loaded modular YAML detection rules."""

    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("question_mark", "app.show_shortcuts", "Shortcuts"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._rules = list(RuleRegistry.load_from_directory().rules)

    def compose(self) -> ComposeResult:
        yield Static("SENTINEL  |  Rules Explorer", classes="brand-bar")
        yield Static(
            "Purpose: Inspect every active credential signature, severity default, and false-positive caveat.\n"
            "CLI equivalent: sentinel rules list",
            classes="context-box",
            markup=False,
        )
        yield DataTable(id="rules_table", cursor_type="row")
        with VerticalScroll(classes="panel"):
            yield Static("Select a rule above.", id="rule_body", markup=False)
        with Horizontal(classes="menu-row"):
            yield Button("Back", id="go_back")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#rules_table", DataTable)
        table.add_columns("Rule ID", "Provider", "Severity", "Base Conf.", "Title")
        for idx, r in enumerate(self._rules):
            table.add_row(
                _plain(r.rule_id),
                _plain(r.provider),
                _styled_severity(r.default_severity),
                _plain(r.base_confidence.value),
                _plain(r.title),
                key=str(idx),
            )
        if self._rules:
            self._show(self._rules[0])

    def _show(self, rule) -> None:
        self.query_one("#rule_body", Static).update(
            _plain(
                f"{rule.title} ({rule.rule_id})\n"
                f"Provider: {rule.provider}  |  Category: {rule.category}\n\n"
                f"False-positive guidance:\n{rule.false_positive_guidance.strip()}\n\n"
                f"Remediation:\n{rule.remediation.strip()}"
            )
        )

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is None:
            return
        try:
            idx = int(str(event.row_key.value))
        except ValueError:
            return
        if 0 <= idx < len(self._rules):
            self._show(self._rules[idx])

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "go_back":
            self.app.pop_screen()


class ReportScreen(Screen[None]):
    """Safely export redacted reports asynchronously from the loaded scan."""

    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("question_mark", "app.show_shortcuts", "Shortcuts"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._exporting = False

    def compose(self) -> ComposeResult:
        yield Static("SENTINEL  |  Export Redacted Report", classes="brand-bar")
        yield Static(
            "Purpose: Save shareable audit output inside the workspace directory with all secrets redacted.\n"
            "CLI equivalent: sentinel report . --format html --output sentinel-report.html",
            classes="context-box",
            markup=False,
        )
        yield Static("", id="rep_source", classes="panel", markup=False)
        yield Input(
            value="sentinel-report",
            placeholder="Safe filename stem (no slashes or '..')",
            id="rep_base",
        )
        with Horizontal(classes="menu-row"):
            yield Button("Export HTML", id="exp_html", classes="primary")
            yield Button("Export Markdown", id="exp_md")
            yield Button("Export JSON", id="exp_json")
            yield Button("Export SARIF", id="exp_sarif")
            yield Button("Go to Scan", id="go_scan")
            yield Button("Back", id="go_back")
        yield Static(
            "Choose a format above to export the currently loaded scan.",
            id="rep_status",
            classes="panel",
            markup=False,
        )
        yield Footer()

    def on_mount(self) -> None:
        self._refresh_source_info()

    def _refresh_source_info(self) -> None:
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        res = state.latest_result
        if res is None:
            self.query_one("#rep_source", Static).update(
                _plain(
                    "No scan is currently loaded.\n"
                    "Run a scan or load a saved scan from Scan History before exporting."
                )
            )
            for bid in ("exp_html", "exp_md", "exp_json", "exp_sarif"):
                self.query_one(f"#{bid}", Button).disabled = True
        else:
            self.query_one("#rep_source", Static).update(
                _plain(
                    f"Loaded scan: {res.scan_id}  |  Scope: {res.scope.value}  |  "
                    f"Completed: {res.completed_at[:19].replace('T', ' ')}\n"
                    f"Findings: {len(res.findings)}  |  Historical exposures: {len(state.exposures)}  |  "
                    f"All credential values redacted."
                )
            )
            for bid in ("exp_html", "exp_md", "exp_json", "exp_sarif"):
                self.query_one(f"#{bid}", Button).disabled = self._exporting

    def _set_exporting(self, exporting: bool) -> None:
        self._exporting = exporting
        has_result = self.app.workspace.latest_result is not None  # type: ignore[attr-defined]
        for bid in ("exp_html", "exp_md", "exp_json", "exp_sarif"):
            try:
                self.query_one(f"#{bid}", Button).disabled = exporting or not has_result
            except NoMatches:
                pass

    def _set_status(self, message: str) -> None:
        try:
            self.query_one("#rep_status", Static).update(_plain(message))
        except NoMatches:
            pass

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "go_back":
            self.app.pop_screen()
            return
        if bid == "go_scan":
            self.app.push_screen(ScanScreen())
            return

        fmt_map = {
            "exp_html": (SupportedFormat.HTML, "html"),
            "exp_md": (SupportedFormat.MARKDOWN, "md"),
            "exp_json": (SupportedFormat.JSON, "json"),
            "exp_sarif": (SupportedFormat.SARIF, "sarif"),
        }
        if bid not in fmt_map or self._exporting:
            return

        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        result = state.latest_result
        if result is None:
            self._set_status("No scan loaded yet. Run a scan or load one from Scan History first.")
            return

        raw_name = self.query_one("#rep_base", Input).value
        try:
            safe_stem = sanitize_report_basename(raw_name)
        except ValueError as exc:
            self._set_status(f"Invalid filename: {exc}")
            return

        fmt, ext = fmt_map[bid]
        output_dir = (state.repo_path if state.repo_path.is_dir() else state.repo_path.parent).resolve()
        dest = (output_dir / f"{safe_stem}.{ext}").resolve()
        if dest.parent != output_dir:
            self._set_status("Refused: output path escapes the target workspace directory.")
            return

        exposures = state.exposures
        self._set_exporting(True)
        self._set_status(f"Exporting {fmt.value.upper()} report to {dest} ...")

        def worker() -> None:
            try:
                rules = RuleRegistry.load_from_directory().rules
                export_report(
                    result,
                    fmt,
                    output_path=dest,
                    exposures=exposures,
                    rules=rules,
                )
                _safe_call_from_thread(
                    self.app,
                    self._set_status,
                    f"Saved {fmt.value.upper()} report to:\n{dest}\n"
                    f"Scan: {result.scan_id}  |  Findings included: {len(result.findings)}  |  "
                    f"Historical exposures: {len(exposures)}  |  Redacted: yes",
                )
            except (OSError, ValueError) as exc:
                _safe_call_from_thread(self.app, self._set_status, f"Export failed: {exc}")
            finally:
                _safe_call_from_thread(self.app, self._set_exporting, False)

        threading.Thread(target=worker, daemon=True).start()


class HomeScreen(Screen[None]):
    """Balanced interactive home workspace shown when `sentinel` runs with no arguments."""

    BINDINGS = [
        Binding("s", "go_scan", "Scan"),
        Binding("f", "go_findings", "Findings"),
        Binding("d", "go_docs", "Docs"),
        Binding("r", "go_rules", "Rules"),
        Binding("e", "go_report", "Export"),
        Binding("o", "go_onboarding", "Onboarding"),
        Binding("question_mark", "app.show_shortcuts", "Shortcuts"),
        Binding("q", "app.quit", "Quit"),
    ]

    def compose(self) -> ComposeResult:
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        git_note = (
            "Git repository detected"
            if is_git_repository(state.repo_path)
            else "Not a Git repo (working-tree scan available)"
        )
        yield Static(
            "SENTINEL  |  Know what you've exposed.  |  Detect. Understand. Prevent.",
            classes="brand-bar",
        )
        with VerticalScroll():
            yield Static(
                f"Workspace: {state.repo_path}  ({git_note})\n"
                "Local-first secret detection, Git exposure forensics, and guided remediation. "
                "Zero code uploads.",
                classes="context-box",
                markup=False,
            )
            with Horizontal(classes="home-grid"):
                with Vertical(classes="home-col-left"):
                    yield Static("WORKFLOWS", classes="accent")
                    yield Button("1. Scan Repository & History  (s)", id="btn_scan", classes="primary home-btn")
                    yield Button("2. Findings & Exposure Inspector  (f)", id="btn_findings", classes="home-btn")
                    yield Button("3. Built-in Documentation  (d)", id="btn_docs", classes="home-btn")
                    yield Button("4. Rules Explorer  (r)", id="btn_rules", classes="home-btn")
                    yield Button("5. Export Redacted Report  (e)", id="btn_report", classes="home-btn")
                    yield Button("6. First-Run Onboarding Guide  (o)", id="btn_onb", classes="home-btn")
                    yield Button("?  Keyboard Shortcuts", id="btn_keys", classes="home-btn")
                    yield Button("Quit  (q)", id="btn_quit", classes="home-btn")
                with Vertical(classes="home-col-right"):
                    yield Static("WORKSPACE STATUS", classes="accent")
                    yield Static(
                        "Checking persisted scan history...",
                        id="home_history_summary",
                        markup=False,
                    )
                    yield Static("\nCLI EQUIVALENTS", classes="accent")
                    yield Static(
                        "sentinel scan .           working tree\n"
                        "sentinel scan . --staged  Git index\n"
                        "sentinel scan . --history commit history\n"
                        "sentinel report . -f html export report\n"
                        "sentinel rules list       18 YAML rules\n"
                        "sentinel docs             offline guides\n",
                        classes="muted",
                        markup=False,
                    )
        yield Footer()

    def on_mount(self) -> None:
        self._apply_responsive_layout()
        self._refresh_home_status()

    def on_resize(self) -> None:
        self._apply_responsive_layout()

    def _apply_responsive_layout(self) -> None:
        if self.size.width and self.size.width < 108:
            self.add_class("narrow")
        else:
            self.remove_class("narrow")

    def on_screen_resume(self) -> None:
        self._refresh_home_status()

    def _refresh_home_status(self) -> None:
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]

        def worker() -> None:
            lines: list[str] = []
            if state.latest_result is not None:
                res = state.latest_result
                counts = count_findings_by_severity(res.findings)
                lines.append(f"Loaded scan: {res.scan_id} ({res.scope.value})")
                lines.append(
                    f"Findings: {len(res.findings)} "
                    f"(C={counts.get('critical', 0)}, H={counts.get('high', 0)}, "
                    f"M={counts.get('medium', 0)}, L={counts.get('low', 0)})"
                )
            try:
                db_path = default_history_db_path(state.repo_path)
                if db_path.exists():
                    entries = ScanHistoryStore(db_path).list_scans(limit=30)
                    if entries:
                        latest = entries[0]
                        count_label = f"{len(entries)}+" if len(entries) == 30 else str(len(entries))
                        lines.append(f"Persisted scans (.sentinel/sentinel.db): {count_label}")
                        target_note = ""
                        if getattr(latest, "target_path", None) and Path(latest.target_path) != state.repo_path:
                            target_note = f" [{Path(latest.target_path).name}]"
                        lines.append(
                            f"Last saved: {latest.scan_id} ({latest.scope.value}{target_note}) "
                            f"{latest.completed_at[:19].replace('T', ' ')} "
                            f"({latest.findings_count} findings, {latest.exposures_count} hist. exp.)"
                        )
                    else:
                        lines.append("No persisted scans yet (.sentinel/sentinel.db is empty).")
                else:
                    lines.append("No persisted scans yet (.sentinel/sentinel.db will be created on first scan).")
            except HistoryStoreError as exc:
                lines.append(f"History unavailable: {exc}")

            state_dir = _state_dir(state.repo_path)
            key_present = (state_dir / "fingerprint.key").exists()
            baseline_present = (state_dir / "baseline.json").exists()
            lines.append(f"HMAC key: {'present' if key_present else 'will initialize on first scan'}")
            lines.append(f"Baseline: {'present' if baseline_present else 'none saved yet'}")

            _safe_call_from_thread(self.app, self._set_home_summary, "\n".join(lines))

        threading.Thread(target=worker, daemon=True).start()

    def _set_home_summary(self, text: str) -> None:
        try:
            self.query_one("#home_history_summary", Static).update(_plain(text))
        except NoMatches:
            pass

    def action_go_scan(self) -> None:
        self.app.push_screen(ScanScreen())

    def action_go_findings(self) -> None:
        self.app.push_screen(FindingsScreen())

    def action_go_docs(self) -> None:
        self.app.push_screen(DocsScreen())

    def action_go_rules(self) -> None:
        self.app.push_screen(RulesScreen())

    def action_go_report(self) -> None:
        self.app.push_screen(ReportScreen())

    def action_go_onboarding(self) -> None:
        self.app.push_screen(OnboardingScreen())

    def on_button_pressed(self, event: Button.Pressed) -> None:
        mapping = {
            "btn_scan": self.action_go_scan,
            "btn_findings": self.action_go_findings,
            "btn_docs": self.action_go_docs,
            "btn_rules": self.action_go_rules,
            "btn_report": self.action_go_report,
            "btn_onb": self.action_go_onboarding,
            "btn_keys": lambda: self.app.action_show_shortcuts(),
            "btn_quit": lambda: self.app.exit(),
        }
        handler = mapping.get(event.button.id or "")
        if handler:
            handler()


class SentinelApp(App[None]):
    """Top-level interactive Textual application for SENTINEL."""

    TITLE = "SENTINEL"
    SUB_TITLE = "Know what you've exposed."
    CSS = _NO_COLOR_CSS if _no_color_enabled() else _COLOR_CSS
    BINDINGS = [
        Binding("question_mark", "show_shortcuts", "Shortcuts"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, initial_path: Path | None = None, start_onboarding: bool = False) -> None:
        super().__init__()
        self.workspace = WorkspaceState(repo_path=(initial_path or Path.cwd()).resolve())
        self._start_onboarding = start_onboarding

    def on_mount(self) -> None:
        self.push_screen(HomeScreen())
        if self._start_onboarding:
            self.push_screen(OnboardingScreen())

    def action_show_shortcuts(self) -> None:
        self.push_screen(ShortcutsModal())


def run_tui(initial_path: Path | None = None, start_onboarding: bool = False) -> None:
    app = SentinelApp(initial_path=initial_path, start_onboarding=start_onboarding)
    app.run()
