"""Interactive SENTINEL terminal workspace built with Textual.

Designed for first-time discoverability: contextual explanations on every
screen, optional skippable onboarding, progressive disclosure for technical
evidence, keyboard shortcut reference, and live searchable built-in docs.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import json
from pathlib import Path
import threading

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, DataTable, Footer, Header, Input, Static

from sentinel_detectors.rules import RuleRegistry
from sentinel_engine import SentinelScanner
from sentinel_git_analysis import (
    GitAnalysisError,
    analyze_git_history,
    enrich_findings_with_history,
    is_git_repository,
    scan_git_diff,
)
from sentinel_intelligence import (
    BaselineStore,
    DocTopic,
    explain_finding_next_step,
    list_docs,
    search_docs,
    suggest_next_actions,
)
from sentinel_reporting import SupportedFormat, export_report
from sentinel_shared import (
    Finding,
    FindingStatus,
    FingerprintKeyManager,
    ScanResult,
    ScanScope,
)


_PREFS_PATH = Path(".sentinel") / "preferences.json"

_LIGHT_CSS = """
Screen {
    background: #F7F7F4;
    color: #202521;
}
.brand-bar {
    background: #245C4A;
    color: #FFFFFF;
    padding: 0 2;
    height: 1;
}
.panel {
    background: #FFFFFF;
    border: solid #E5E7E2;
    padding: 1 2;
    margin: 1 2;
}
.context-box {
    background: #FFFFFF;
    border-left: thick #245C4A;
    border-top: solid #E5E7E2;
    border-right: solid #E5E7E2;
    border-bottom: solid #E5E7E2;
    padding: 1 2;
    margin: 0 2 1 2;
    color: #202521;
}
.title {
    text-style: bold;
    color: #202521;
}
.muted {
    color: #737970;
}
.accent {
    color: #245C4A;
    text-style: bold;
}
.menu-row {
    margin: 0 2;
    height: auto;
}
Button {
    margin: 0 1 1 0;
    background: #FFFFFF;
    color: #202521;
    border: solid #A7B8A7;
}
Button.primary {
    background: #245C4A;
    color: #FFFFFF;
    border: solid #245C4A;
}
Button.danger {
    background: #FFFFFF;
    color: #B42318;
    border: solid #B42318;
}
DataTable {
    background: #FFFFFF;
    color: #202521;
    border: solid #E5E7E2;
    margin: 0 2;
    height: 1fr;
}
Input {
    background: #FFFFFF;
    color: #202521;
    border: solid #A7B8A7;
    margin: 0 2 1 2;
}
"""


def _load_prefs(base_dir: Path) -> dict[str, object]:
    p = base_dir / _PREFS_PATH
    if not p.exists():
        return {"onboarding_completed": False}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"onboarding_completed": False}


def _save_prefs(base_dir: Path, data: dict[str, object]) -> None:
    p = base_dir / _PREFS_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


@dataclass
class WorkspaceState:
    repo_path: Path
    latest_result: ScanResult | None = None
    exposures: tuple = ()
    show_technical_details: bool = False


class ShortcutsModal(ModalScreen[None]):
    """Global keyboard shortcut reference bound to '?'."""

    BINDINGS = [Binding("escape", "dismiss", "Close"), Binding("q", "dismiss", "Close")]

    def compose(self) -> ComposeResult:
        with Vertical(classes="panel"):
            yield Static("GLOBAL KEYBOARD SHORTCUTS", classes="accent")
            yield Static(
                "  s         Open Scan screen\n"
                "  f         Open Findings Inspector\n"
                "  d         Open Built-in Documentation\n"
                "  r         Open Rules Explorer\n"
                "  e         Export Redacted Report\n"
                "  o         Open/restart First-Run Onboarding\n"
                "  t         Toggle technical detail view (in Findings)\n"
                "  ?         Show this shortcut reference\n"
                "  Esc       Go back to previous screen\n"
                "  q         Quit SENTINEL",
            )
            yield Button("Close (Esc)", id="close_modal", classes="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss()


class OnboardingScreen(Screen[None]):
    """Optional, skippable 6-step guided onboarding walkthrough."""

    BINDINGS = [Binding("escape", "app.pop_screen", "Back"), Binding("question_mark", "app.show_shortcuts", "Shortcuts")]

    STEPS: tuple[tuple[str, str, str], ...] = (
        (
            "1 / 6 — Repository Selection",
            "Pick the local repository you want SENTINEL to inspect. Everything runs locally on your machine — source code is never uploaded.",
            "CLI equivalent: sentinel scan <path>",
        ),
        (
            "2 / 6 — Initial Working-Tree Scan",
            "Start with the current working tree to catch hardcoded API keys, tokens, database URLs, and private keys in active files.",
            "CLI equivalent: sentinel scan .",
        ),
        (
            "3 / 6 — Understanding Findings",
            "SENTINEL separates Detection Confidence (how strongly evidence points to a real secret) from Security Severity (how serious an exposure could be).",
            "CLI equivalent: sentinel docs detection_confidence",
        ),
        (
            "4 / 6 — Investigating Detection Evidence",
            "Every finding lists the exact signals behind it (signature, Shannon entropy, naming/path context, Python AST). Toggle Technical Details when you need raw stats.",
            "CLI equivalent: sentinel rules list",
        ),
        (
            "5 / 6 — Git History Analysis",
            "Deleting a credential from a file does NOT revoke it or remove it from older commits. Run a history scan to see first/latest exposure commits.",
            "CLI equivalent: sentinel scan . --history",
        ),
        (
            "6 / 6 — Baselines & Policies",
            "Record reviewed false positives or legacy risks in .sentinel/baseline.json using keyed HMAC fingerprints (never raw secrets) and written reasons.",
            "CLI equivalent: sentinel baseline create .",
        ),
    )

    def __init__(self) -> None:
        super().__init__()
        self._step = 0

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("SENTINEL  |  First-Run Onboarding (skippable anytime)", classes="brand-bar")
        with Vertical(classes="panel"):
            yield Static("", id="onb_title", classes="title")
            yield Static("", id="onb_body")
            yield Static("", id="onb_cli", classes="muted")
            with Horizontal(classes="menu-row"):
                yield Button("Back", id="onb_prev")
                yield Button("Next", id="onb_next", classes="primary")
                yield Button("Skip & Open Home", id="onb_skip")
        yield Footer()

    def on_mount(self) -> None:
        self._render_step()

    def _render_step(self) -> None:
        title, body, cli = self.STEPS[self._step]
        self.query_one("#onb_title", Static).update(title)
        self.query_one("#onb_body", Static).update(f"\n{body}\n")
        self.query_one("#onb_cli", Static).update(cli)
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
    """Run working-tree, staged, or Git history scans with real progress updates."""

    BINDINGS = [Binding("escape", "app.pop_screen", "Back"), Binding("question_mark", "app.show_shortcuts", "Shortcuts")]

    def __init__(self) -> None:
        super().__init__()
        self._cancel_event: threading.Event | None = None

    def compose(self) -> ComposeResult:
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        yield Header(show_clock=False)
        yield Static("SENTINEL  |  Scan Repository", classes="brand-bar")
        yield Static(
            "Purpose: Discover exposed credentials without uploading code.\n"
            "Why it matters: Catching secrets locally prevents accidental leaks into shared Git history.\n"
            "CLI equivalents: sentinel scan .  |  sentinel scan . --staged  |  sentinel scan . --history",
            classes="context-box",
        )
        yield Input(value=str(state.repo_path), placeholder="Repository path", id="repo_input")
        with Horizontal(classes="menu-row"):
            yield Button("Scan Working Tree", id="run_wt", classes="primary")
            yield Button("Scan Staged Diff", id="run_staged")
            yield Button("Scan With Git History", id="run_history")
            yield Button("Cancel Scan", id="cancel_scan", classes="danger")
        yield Static("Ready. Choose a scan scope above.", id="scan_status", classes="panel")
        with Horizontal(classes="menu-row"):
            yield Button("Inspect Findings", id="open_findings")
            yield Button("Export Report", id="open_report")
            yield Button("Back Home", id="go_back")
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "go_back":
            self.app.pop_screen()
        elif event.button.id == "open_findings":
            self.app.push_screen(FindingsScreen())
        elif event.button.id == "open_report":
            self.app.push_screen(ReportScreen())
        elif event.button.id == "cancel_scan":
            if self._cancel_event:
                self._cancel_event.set()
                self._set_status("Cancellation requested — stopping after current item...")
        elif event.button.id in ("run_wt", "run_staged", "run_history"):
            raw = self.query_one("#repo_input", Input).value.strip() or "."
            target = Path(raw).resolve()
            if not target.exists():
                self._set_status(f"Error: path does not exist: {target}")
                return
            self.app.workspace.repo_path = target  # type: ignore[attr-defined]
            self._start_scan(target, event.button.id)

    def _set_status(self, message: str) -> None:
        self.query_one("#scan_status", Static).update(message)

    def _start_scan(self, target: Path, mode: str) -> None:
        cancel = threading.Event()
        self._cancel_event = cancel
        self._set_status(f"Scanning {target} ...")

        def worker() -> None:
            try:
                base_dir = target if target.is_dir() else target.parent
                key_mgr = (
                    FingerprintKeyManager.load_or_create(base_dir / ".sentinel")
                    if (base_dir / ".sentinel" / "fingerprint.key").exists()
                    else FingerprintKeyManager.ephemeral()
                )
                scanner = SentinelScanner(key_manager=key_mgr)

                if mode == "run_staged":
                    diff_findings = scan_git_diff(scanner, target, staged=True)
                    wt = scanner.scan_path(target, scope=ScanScope.STAGED, cancel_event=cancel)
                    result = replace(
                        wt,
                        findings=tuple(diff_findings),
                        summary=replace(wt.summary, findings_count=len(diff_findings)),
                    )
                    exposures = ()
                else:
                    scope = ScanScope.FULL if mode == "run_history" else ScanScope.WORKING_TREE

                    def on_progress(idx: int, total: int, rel: str) -> None:
                        if idx == 1 or idx == total or idx % 15 == 0:
                            self.app.call_from_thread(
                                self._set_status,
                                f"Scanning files ({idx}/{total}): {rel}",
                            )

                    result = scanner.scan_path(
                        target,
                        scope=scope,
                        cancel_event=cancel,
                        progress_callback=on_progress,
                    )
                    exposures = ()
                    if mode == "run_history" and not cancel.is_set():
                        self.app.call_from_thread(self._set_status, "Inspecting Git commit history...")
                        hist = analyze_git_history(
                            scanner,
                            target,
                            working_tree_fingerprints={f.fingerprint for f in result.findings},
                            cancel_event=cancel,
                        )
                        exposures = hist.exposures
                        result = replace(
                            result,
                            findings=tuple(enrich_findings_with_history(result.findings, exposures)),
                        )

                state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
                state.latest_result = result
                state.exposures = exposures
                s = result.summary
                next_lines = "\n".join(
                    f"  - {a.label}: {a.command}" for a in suggest_next_actions(result)[:3]
                )
                summary_text = (
                    f"Scan complete ({result.scan_id}) — cancelled={result.cancelled}\n"
                    f"Files scanned: {s.files_scanned} | Skipped (bin/size/excl): "
                    f"{s.files_skipped_binary}/{s.files_skipped_size}/{s.files_skipped_excluded} | "
                    f"Elapsed: {s.elapsed_seconds:.3f}s\n"
                    f"Findings: {s.findings_count} "
                    f"(critical={s.findings_by_severity.get('critical', 0)}, "
                    f"high={s.findings_by_severity.get('high', 0)}, "
                    f"medium={s.findings_by_severity.get('medium', 0)}, "
                    f"low={s.findings_by_severity.get('low', 0)})\n\n"
                    f"Suggested next steps:\n{next_lines}"
                )
                self.app.call_from_thread(self._set_status, summary_text)
            except (GitAnalysisError, OSError, ValueError) as exc:
                self.app.call_from_thread(self._set_status, f"Scan error: {exc}")

        threading.Thread(target=worker, daemon=True).start()


class FindingsScreen(Screen[None]):
    """Investigate findings, toggle progressive technical details, and triage safely."""

    BINDINGS = [
        Binding("escape", "app.pop_screen", "Back"),
        Binding("t", "toggle_tech", "Tech Details"),
        Binding("question_mark", "app.show_shortcuts", "Shortcuts"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._selected: Finding | None = None

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("SENTINEL  |  Findings Inspector", classes="brand-bar")
        yield Static(
            "What this displays: Redacted findings from your latest scan with separate Severity and Confidence.\n"
            "Why it matters: Investigate evidence before rotating or marking a value as a false positive.\n"
            "Shortcuts: arrows select  |  t toggle technical details  |  Esc back",
            classes="context-box",
        )
        yield DataTable(id="findings_table", cursor_type="row")
        with VerticalScroll(classes="panel", id="detail_scroll"):
            yield Static("Run a scan first, or select a finding above.", id="finding_detail")
        with Horizontal(classes="menu-row"):
            yield Button("Toggle Technical Details (t)", id="toggle_tech")
            yield Button("Mark False Positive", id="mark_fp")
            yield Button("Mark Accepted Risk", id="mark_ar")
            yield Button("Back", id="go_back")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#findings_table", DataTable)
        table.add_columns("ID", "Severity", "Confidence", "Title", "Location", "Status")
        self._populate()

    def _populate(self) -> None:
        table = self.query_one("#findings_table", DataTable)
        table.clear()
        result = self.app.workspace.latest_result  # type: ignore[attr-defined]
        if not result or not result.findings:
            self.query_one("#finding_detail", Static).update(
                "No findings loaded. Open Scan Repository to scan a project."
            )
            return
        for idx, f in enumerate(result.findings):
            table.add_row(
                f.finding_id,
                f.severity.value.upper(),
                f.confidence.value,
                f.title,
                f"{f.location.file_path}:{f.location.line_number}",
                f.status.value,
                key=str(idx),
            )
        self._selected = result.findings[0]
        self._render_detail()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        result = self.app.workspace.latest_result  # type: ignore[attr-defined]
        if not result or event.row_key.value is None:
            return
        idx = int(event.row_key.value)
        if 0 <= idx < len(result.findings):
            self._selected = result.findings[idx]
            self._render_detail()

    def action_toggle_tech(self) -> None:
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        state.show_technical_details = not state.show_technical_details
        self._render_detail()

    def _render_detail(self) -> None:
        f = self._selected
        if f is None:
            return
        tech = self.app.workspace.show_technical_details  # type: ignore[attr-defined]
        signals_txt = "\n".join(f"  - [{s.method.value}] {s.label}: {s.detail}" for s in f.signals)
        text = (
            f"{f.finding_id} — {f.title}\n"
            f"Location: {f.location.file_path}:{f.location.line_number}\n"
            f"Severity: {f.severity.value.upper()}  |  Confidence: {f.confidence.value}  |  "
            f"Verification: {f.verification_status.value}\n"
            f"Redacted value: {f.redacted_value}\n"
            f"Snippet: {f.location.context_snippet}\n\n"
            f"Why flagged:\n{f.explanation}\n{signals_txt}\n\n"
            f"Next safe step: {explain_finding_next_step(f)}\n"
            f"Remediation: {f.remediation}"
        )
        if tech:
            text += (
                "\n\n--- Technical Details (progressive disclosure) ---\n"
                f"Rule ID: {f.rule_id}  |  Provider: {f.provider}  |  Category: {f.category}\n"
                f"Heuristic score: {f.confidence_score:.3f} (not a calibrated probability)\n"
                f"Fingerprint: {f.fingerprint}\n"
                f"First seen commit: {f.first_seen_commit or 'n/a'}  |  "
                f"Latest seen: {f.latest_seen_commit or 'n/a'}  |  "
                f"In working tree: {f.in_working_tree}"
            )
        self.query_one("#finding_detail", Static).update(text)

    def _record_status(self, status: FindingStatus, reason: str) -> None:
        if self._selected is None:
            return
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        base = state.repo_path if state.repo_path.is_dir() else state.repo_path.parent
        bpath = base / ".sentinel" / "baseline.json"
        store = BaselineStore.load(bpath)
        store.record_decision(self._selected, status, reason, reviewed_by="tui-user")
        store.save(bpath)
        if state.latest_result is not None:
            applied, _ = store.apply_to_findings(state.latest_result.findings)
            state.latest_result = replace(state.latest_result, findings=tuple(applied))
            self._populate()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "go_back":
            self.app.pop_screen()
        elif event.button.id == "toggle_tech":
            self.action_toggle_tech()
        elif event.button.id == "mark_fp":
            self._record_status(FindingStatus.FALSE_POSITIVE, "Reviewed in TUI as false positive.")
        elif event.button.id == "mark_ar":
            self._record_status(FindingStatus.ACCEPTED_RISK, "Reviewed in TUI as accepted risk.")


class DocsScreen(Screen[None]):
    """Live searchable built-in documentation and security concepts."""

    BINDINGS = [Binding("escape", "app.pop_screen", "Back"), Binding("question_mark", "app.show_shortcuts", "Shortcuts")]

    def __init__(self) -> None:
        super().__init__()
        self._topics: list[DocTopic] = list_docs()

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("SENTINEL  |  Built-in Documentation & Concepts", classes="brand-bar")
        yield Static(
            "Purpose: Learn security terminology, scanning workflows, and troubleshooting without leaving the terminal.\n"
            "CLI equivalent: sentinel docs <keywords>",
            classes="context-box",
        )
        yield Input(placeholder="Search docs (e.g. entropy, rotation, baseline, sarif)...", id="doc_search")
        yield DataTable(id="docs_table", cursor_type="row")
        with VerticalScroll(classes="panel"):
            yield Static("Select a topic above to read the explanation.", id="doc_body")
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
            table.add_row(t.topic_id, t.category, t.title, t.summary, key=str(idx))
        if topics:
            self._show(topics[0])
        else:
            self.query_one("#doc_body", Static).update("No matching documentation topics.")

    def _show(self, topic: DocTopic) -> None:
        examples = "\n".join(f"  {ex}" for ex in topic.cli_examples)
        self.query_one("#doc_body", Static).update(
            f"{topic.title} [{topic.category}]\n\n"
            f"{topic.body}\n\n"
            f"Why it matters:\n{topic.why_it_matters}\n\n"
            f"CLI examples:\n{examples}\n\n"
            f"Related: {', '.join(topic.related_topics)}"
        )

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "doc_search":
            self._fill(search_docs(event.value))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is None:
            return
        idx = int(event.row_key.value)
        if 0 <= idx < len(self._topics):
            self._show(self._topics[idx])

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "go_back":
            self.app.pop_screen()


class RulesScreen(Screen[None]):
    """Browse loaded modular YAML detection rules."""

    BINDINGS = [Binding("escape", "app.pop_screen", "Back"), Binding("question_mark", "app.show_shortcuts", "Shortcuts")]

    def __init__(self) -> None:
        super().__init__()
        self._rules = list(RuleRegistry.load_from_directory().rules)

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("SENTINEL  |  Rules Explorer", classes="brand-bar")
        yield Static(
            "Purpose: Inspect every active credential signature, severity default, and false-positive caveat.\n"
            "CLI equivalent: sentinel rules list",
            classes="context-box",
        )
        yield DataTable(id="rules_table", cursor_type="row")
        with VerticalScroll(classes="panel"):
            yield Static("Select a rule above.", id="rule_body")
        with Horizontal(classes="menu-row"):
            yield Button("Back", id="go_back")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#rules_table", DataTable)
        table.add_columns("Rule ID", "Provider", "Severity", "Base Conf.", "Title")
        for idx, r in enumerate(self._rules):
            table.add_row(r.rule_id, r.provider, r.default_severity.value, r.base_confidence.value, r.title, key=str(idx))
        if self._rules:
            self._show(self._rules[0])

    def _show(self, rule) -> None:
        self.query_one("#rule_body", Static).update(
            f"{rule.title} ({rule.rule_id})\n"
            f"Provider: {rule.provider}  |  Category: {rule.category}\n\n"
            f"False-positive guidance:\n{rule.false_positive_guidance.strip()}\n\n"
            f"Remediation:\n{rule.remediation.strip()}"
        )

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is None:
            return
        idx = int(event.row_key.value)
        if 0 <= idx < len(self._rules):
            self._show(self._rules[idx])

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "go_back":
            self.app.pop_screen()


class ReportScreen(Screen[None]):
    """Export redacted JSON, SARIF, Markdown, or HTML reports from the latest scan."""

    BINDINGS = [Binding("escape", "app.pop_screen", "Back"), Binding("question_mark", "app.show_shortcuts", "Shortcuts")]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Static("SENTINEL  |  Export Redacted Report", classes="brand-bar")
        yield Static(
            "Purpose: Save shareable audit output with all credential values redacted by default.\n"
            "CLI equivalent: sentinel report . --format html --output sentinel-report.html",
            classes="context-box",
        )
        yield Input(value="sentinel-report", placeholder="Base output filename (without extension)", id="rep_base")
        with Horizontal(classes="menu-row"):
            yield Button("Export HTML", id="exp_html", classes="primary")
            yield Button("Export Markdown", id="exp_md")
            yield Button("Export JSON", id="exp_json")
            yield Button("Export SARIF", id="exp_sarif")
            yield Button("Back", id="go_back")
        yield Static("Choose a format above to export the latest scan (runs a working-tree scan if none loaded yet).", id="rep_status", classes="panel")
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "go_back":
            self.app.pop_screen()
            return
        fmt_map = {
            "exp_html": (SupportedFormat.HTML, "html"),
            "exp_md": (SupportedFormat.MARKDOWN, "md"),
            "exp_json": (SupportedFormat.JSON, "json"),
            "exp_sarif": (SupportedFormat.SARIF, "sarif"),
        }
        if event.button.id not in fmt_map:
            return
        fmt, ext = fmt_map[event.button.id]
        state: WorkspaceState = self.app.workspace  # type: ignore[attr-defined]
        scanner = SentinelScanner()
        result = state.latest_result or scanner.scan_path(state.repo_path)
        state.latest_result = result
        base_name = self.query_one("#rep_base", Input).value.strip() or "sentinel-report"
        dest = state.repo_path / f"{base_name}.{ext}" if state.repo_path.is_dir() else Path(f"{base_name}.{ext}")
        export_report(result, fmt, output_path=dest, exposures=state.exposures, rules=scanner.registry.rules)
        self.query_one("#rep_status", Static).update(
            f"Saved {fmt.value.upper()} report to:\n{dest.resolve()}\n"
            f"Findings included: {result.summary.findings_count} (all values redacted)."
        )


class HomeScreen(Screen[None]):
    """Interactive home menu shown when `sentinel` runs with no arguments."""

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
        git_note = "Git repository detected" if is_git_repository(state.repo_path) else "Not a Git repo (working-tree scan available)"
        yield Header(show_clock=False)
        yield Static("SENTINEL  |  Know what you've exposed.  |  Detect. Understand. Prevent.", classes="brand-bar")
        yield Static(
            f"Target workspace: {state.repo_path}  ({git_note})\n"
            "Local-first secret detection, exposure intelligence, and guided remediation.\n"
            "New to SENTINEL? Start with First-Run Onboarding (o) or Built-in Docs (d).",
            classes="context-box",
        )
        with Vertical(classes="panel"):
            yield Static("WORKFLOWS", classes="accent")
            yield Button("1. Scan Repository  (s)", id="btn_scan", classes="primary")
            yield Button("2. Findings Inspector  (f)", id="btn_findings")
            yield Button("3. Built-in Documentation & Concepts  (d)", id="btn_docs")
            yield Button("4. Rules Explorer  (r)", id="btn_rules")
            yield Button("5. Export Redacted Report  (e)", id="btn_report")
            yield Button("6. First-Run Onboarding Guide  (o)", id="btn_onb")
            yield Button("?  Keyboard Shortcuts", id="btn_keys")
            yield Button("Quit  (q)", id="btn_quit")
        yield Footer()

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
    CSS = _LIGHT_CSS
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
