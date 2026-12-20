"""Discoverable SENTINEL command-line interface (`sentinel`)."""

import json
from pathlib import Path
import platform
import shutil
import sys
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
import typer

from sentinel_cli.help_catalog import COMMAND_HELP, format_epilog
from sentinel_detectors.entropy import EntropyConfig
from sentinel_detectors.rules import RuleRegistry, default_rules_dir
from sentinel_engine import ScanConfig, SentinelScanner
from sentinel_git_analysis import (
    GitAnalysisError,
    analyze_git_history,
    enrich_findings_with_history,
    is_git_repository,
    scan_git_diff,
    scan_git_index,
)
from sentinel_intelligence import (
    BaselineLoadError,
    BaselineStore,
    HistoryStoreError,
    ScanHistoryStore,
    default_history_db_path,
    explain_finding_next_step,
    get_doc,
    list_docs,
    search_docs,
    suggest_next_actions,
)
from sentinel_reporting import SupportedFormat, export_report
from sentinel_shared import (
    FingerprintKeyError,
    FingerprintKeyManager,
    SEVERITY_ORDER,
    ScanResult,
    ScanScope,
    Severity,
    count_findings_by_severity,
    find_repo_state_dir,
    rebuild_scan_result,
)


console = Console()
err_console = Console(stderr=True)

app = typer.Typer(
    name="sentinel",
    help=(
        "SENTINEL - Know what you've exposed. Local-first secret detection, "
        "repository security, and exposure intelligence. Run `sentinel` with "
        "no arguments to open the interactive terminal workspace."
    ),
    no_args_is_help=False,
    add_completion=False,
)

baseline_app = typer.Typer(help="Create or inspect HMAC-fingerprinted repository baselines.")
rules_app = typer.Typer(help="List and inspect modular credential detection rules.")
app.add_typer(baseline_app, name="baseline")
app.add_typer(rules_app, name="rules")

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold dark_orange",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFORMATIONAL: "dim",
}


def _print_non_interactive_intro() -> None:
    console.print(
        Panel.fit(
            "[bold]SENTINEL[/bold] - Know what you've exposed.\n"
            "Detect. Understand. Prevent.\n\n"
            "Run in an interactive terminal to launch the guided TUI, or use:\n"
            "  sentinel scan .           Scan current directory\n"
            "  sentinel scan . --history Include Git commit history\n"
            "  sentinel report .         Export redacted HTML/SARIF/MD/JSON report\n"
            "  sentinel docs             Search built-in documentation & concepts\n"
            "  sentinel help [command]   Show detailed manual for any command\n"
            "  sentinel doctor           Verify local environment",
            title="Quick Start",
            border_style="green",
        )
    )


@app.callback(invoke_without_command=True)
def main_callback(ctx: typer.Context) -> None:
    """Launch the interactive TUI when `sentinel` is run without arguments."""
    if ctx.invoked_subcommand is not None:
        return
    if sys.stdin.isatty() and sys.stdout.isatty():
        _start_tui(Path.cwd(), start_onboarding=False)
    else:
        _print_non_interactive_intro()


def _start_tui(initial_path: Path, start_onboarding: bool) -> None:
    try:
        from sentinel_tui.app import run_tui
    except ImportError as exc:
        err_console.print(
            "[red]Interactive TUI dependencies are missing.[/red] "
            "Install with: pip install -e '.[cli,tui]'"
        )
        raise typer.Exit(code=2) from exc
    run_tui(initial_path=initial_path, start_onboarding=start_onboarding)


def _load_key_manager_for_target(target_path: Path) -> FingerprintKeyManager:
    state_dir = find_repo_state_dir(target_path)
    return FingerprintKeyManager.load_or_create(state_dir, allow_create=True)


def _persist_scan_best_effort(result: ScanResult, exposures=()) -> None:
    try:
        store = ScanHistoryStore(default_history_db_path(Path(result.target_path)))
        store.save_scan(result, exposures=exposures)
    except HistoryStoreError as exc:
        err_console.print(f"[yellow]Warning:[/yellow] Could not save scan history: {exc}")


def _should_fail(findings, fail_on: str) -> bool:
    level = fail_on.strip().lower()
    if level == "none":
        return False
    threshold = SEVERITY_ORDER[Severity(level)]
    return any(
        (not f.suppressed) and SEVERITY_ORDER[f.severity] >= threshold
        for f in findings
    )


def _render_findings_table(
    result: ScanResult,
    include_suppressed: bool,
    exposures=(),
) -> None:
    s = result.summary
    counts = count_findings_by_severity(result.findings)
    historical_deleted = [
        exp
        for exp in exposures
        if getattr(exp, "was_deleted", False) or not getattr(exp, "in_working_tree", True)
    ]
    console.print(
        Panel(
            f"[bold]Target:[/bold] {result.target_path}\n"
            f"[bold]Scope:[/bold] {result.scope.value}   "
            f"[bold]Completed:[/bold] {result.completed_at}   "
            f"[bold]Files scanned:[/bold] {s.files_scanned}/{s.files_discovered}   "
            f"[bold]Skipped (bin/size/excl):[/bold] "
            f"{s.files_skipped_binary}/{s.files_skipped_size}/{s.files_skipped_excluded}   "
            f"[bold]Elapsed:[/bold] {s.elapsed_seconds:.3f}s\n"
            f"[bold]Findings:[/bold] {len(result.findings)} "
            f"(critical={counts.get('critical', 0)}, "
            f"high={counts.get('high', 0)}, "
            f"medium={counts.get('medium', 0)}, "
            f"low={counts.get('low', 0)})   "
            f"[bold]Historical exposures:[/bold] {len(exposures)} "
            f"(deleted-in-history={len(historical_deleted)})",
            title=f"SENTINEL Scan - {result.scan_id}",
            border_style="green" if len(result.findings) == 0 and not historical_deleted else "yellow",
        )
    )

    visible = [
        f for f in result.findings if include_suppressed or not f.suppressed
    ]
    if not visible:
        console.print("[green]No active findings detected in this scope.[/green]")
    else:
        table = Table(show_header=True, header_style="bold")
        table.add_column("ID", style="dim", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Confidence", no_wrap=True)
        table.add_column("Exposure", no_wrap=True)
        table.add_column("Finding")
        table.add_column("Location")
        table.add_column("Redacted")
        table.add_column("Status", style="dim")

        for f in visible:
            style = _SEVERITY_STYLE.get(f.severity, "")
            loc = f"{f.location.file_path}:{f.location.line_number}"
            table.add_row(
                f.finding_id,
                f"[{style}]{f.severity.value.upper()}[/{style}]",
                f.confidence.value,
                f.effective_exposure_status().value,
                f.title,
                loc,
                f.redacted_value,
                f.status.value,
            )
        console.print(table)
        top = visible[0]
        console.print(
            Panel(
                f"[bold]{top.finding_id} - {top.title}[/bold]\n"
                f"{top.explanation}\n\n"
                f"[bold]Next safe step:[/bold] {explain_finding_next_step(top)}",
                title="Top Finding Context (run `sentinel` for full interactive inspection)",
                border_style="cyan",
            )
        )

    if historical_deleted:
        hist_table = Table(
            title=(
                f"Deleted Historical Exposures ({len(historical_deleted)}) "
                "? Still in Git History, NOT Revoked (Revocation: UNVERIFIED)"
            ),
            show_header=True,
            header_style="bold yellow",
        )
        hist_table.add_column("Rule ID")
        hist_table.add_column("First Commit")
        hist_table.add_column("Latest Commit")
        hist_table.add_column("Paths")
        hist_table.add_column("Reappeared")
        for exp in historical_deleted:
            hist_table.add_row(
                str(getattr(exp, "rule_id", "")),
                str(getattr(exp, "first_seen_commit", "")),
                str(getattr(exp, "latest_seen_commit", "")),
                ", ".join(getattr(exp, "file_paths", ())),
                "yes" if getattr(exp, "reappeared", False) else "no",
            )
        console.print(hist_table)

    actions = suggest_next_actions(result)
    if actions:
        console.print("\n[bold]Recommended next steps:[/bold]")
        for action in actions:
            console.print(f"  - [bold]{action.label}[/bold]: {action.reason}  [dim]({action.command})[/dim]")

@app.command(
    help="Scan a file, directory, staged diff, or Git history for exposed credentials.",
    epilog=format_epilog("scan"),
)
def scan(
    path: str = typer.Argument(".", help="Target file or repository directory."),
    history: bool = typer.Option(False, "--history", help="Include Git commit history forensics."),
    staged: bool = typer.Option(False, "--staged", help="Scan only staged Git diff additions."),
    unstaged: bool = typer.Option(False, "--unstaged", help="Scan only unstaged Git diff additions."),
    max_commits: int = typer.Option(500, "--max-commits", min=1, help="Max commits to inspect with --history."),
    baseline: Optional[str] = typer.Option(None, "--baseline", help="Path to baseline JSON file."),
    output_format: str = typer.Option("table", "--format", "-f", help="table | json | sarif | markdown | html"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write formatted output to this path."),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit 1 at/above: none|low|medium|high|critical."),
    include_suppressed: bool = typer.Option(False, "--include-suppressed", help="Display baseline-suppressed findings."),
    no_ast: bool = typer.Option(False, "--no-ast", help="Disable Python AST analysis."),
) -> None:
    target = Path(path).resolve()
    if not target.exists():
        err_console.print(f"[red]Error:[/red] Target path does not exist: {target}")
        raise typer.Exit(code=2)

    valid_formats = {"table", "json", "sarif", "markdown", "html"}
    fmt = output_format.strip().lower()
    if fmt not in valid_formats:
        err_console.print(f"[red]Error:[/red] Unknown format '{output_format}'. Choose from: {', '.join(sorted(valid_formats))}.")
        raise typer.Exit(code=2)

    valid_fail = {"none", "low", "medium", "high", "critical"}
    if fail_on.strip().lower() not in valid_fail:
        err_console.print(f"[red]Error:[/red] Invalid --fail-on value '{fail_on}'.")
        raise typer.Exit(code=2)

    if staged and unstaged:
        err_console.print("[red]Error:[/red] Choose either --staged or --unstaged, not both.")
        raise typer.Exit(code=2)
    if history and (staged or unstaged):
        err_console.print("[red]Error:[/red] --history cannot be combined with --staged or --unstaged.")
        raise typer.Exit(code=2)

    try:
        key_mgr = _load_key_manager_for_target(target)
    except FingerprintKeyError as exc:
        err_console.print(f"[red]Fingerprint key error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    scanner = SentinelScanner(
        key_manager=key_mgr,
        config=ScanConfig(include_entropy_ast=not no_ast),
    )

    exposures = ()
    try:
        if staged:
            result = scan_git_index(scanner, target)
        elif unstaged:
            diff_findings = scan_git_diff(scanner, target, staged=False)
            from sentinel_shared import ScanSummary, utc_now_iso
            import uuid

            now = utc_now_iso()
            touched_files = len({f.location.file_path for f in diff_findings})
            result = ScanResult(
                scan_id=f"SCN-{uuid.uuid4().hex[:12].upper()}",
                target_path=str(target),
                scope=ScanScope.UNSTAGED,
                started_at=now,
                completed_at=now,
                findings=tuple(diff_findings),
                errors=(),
                summary=ScanSummary(
                    files_discovered=touched_files,
                    files_scanned=touched_files,
                    files_skipped_binary=0,
                    files_skipped_size=0,
                    files_skipped_excluded=0,
                    error_count=0,
                    findings_count=len(diff_findings),
                    findings_by_severity=count_findings_by_severity(diff_findings),
                    elapsed_seconds=0.0,
                ),
            )
        else:
            scope = ScanScope.FULL if history else ScanScope.WORKING_TREE
            result = scanner.scan_path(target, scope=scope)
            if history:
                wt_fps = {f.fingerprint for f in result.findings}
                hist = analyze_git_history(
                    scanner,
                    target,
                    max_commits=max_commits,
                    working_tree_fingerprints=wt_fps,
                )
                exposures = hist.exposures
                enriched = enrich_findings_with_history(result.findings, exposures)
                result = rebuild_scan_result(result, findings=enriched)
    except GitAnalysisError as exc:
        err_console.print(f"[red]Git error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if baseline:
        bpath = Path(baseline)
        if not bpath.exists():
            err_console.print(f"[red]Error:[/red] Baseline file not found: {bpath}")
            raise typer.Exit(code=2)
        try:
            store = BaselineStore.load(bpath)
        except BaselineLoadError as exc:
            err_console.print(f"[red]Baseline error:[/red] {exc}")
            raise typer.Exit(code=2) from exc
        applied, _ = store.apply_to_findings(result.findings)
        result = rebuild_scan_result(result, findings=applied)

    _persist_scan_best_effort(result, exposures=exposures)

    if fmt == "table":
        _render_findings_table(result, include_suppressed=include_suppressed, exposures=exposures)
    else:
        rendered = export_report(
            result,
            SupportedFormat(fmt),
            output_path=output,
            exposures=exposures,
            rules=scanner.registry.rules,
        )
        if output:
            console.print(f"[green]Saved {fmt.upper()} report:[/green] {Path(output).resolve()}")
        else:
            typer.echo(rendered, nl=False)

    if _should_fail(result.findings, fail_on):
        raise typer.Exit(code=1)


@app.command(
    help="Export a redacted security report (json, sarif, markdown, html).",
    epilog=format_epilog("report"),
)
def report(
    path: str = typer.Argument(".", help="Target file or repository directory."),
    output_format: str = typer.Option("html", "--format", "-f", help="json | sarif | markdown | html"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output report file path."),
    history: bool = typer.Option(False, "--history", help="Include Git history exposure timeline."),
    max_commits: int = typer.Option(500, "--max-commits", min=1, help="Max commits to inspect with --history."),
    baseline: Optional[str] = typer.Option(None, "--baseline", help="Optional baseline JSON path."),
) -> None:
    target = Path(path).resolve()
    if not target.exists():
        err_console.print(f"[red]Error:[/red] Target path does not exist: {target}")
        raise typer.Exit(code=2)

    fmt_name = output_format.strip().lower()
    try:
        fmt = SupportedFormat(fmt_name)
    except ValueError as exc:
        err_console.print("[red]Error:[/red] Format must be one of: json, sarif, markdown, html.")
        raise typer.Exit(code=2) from exc

    ext_map = {
        SupportedFormat.JSON: "json",
        SupportedFormat.SARIF: "sarif",
        SupportedFormat.MARKDOWN: "md",
        SupportedFormat.HTML: "html",
    }
    dest = Path(output) if output else Path(f"sentinel-report.{ext_map[fmt]}")

    try:
        key_mgr = _load_key_manager_for_target(target)
    except FingerprintKeyError as exc:
        err_console.print(f"[red]Fingerprint key error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    scanner = SentinelScanner(key_manager=key_mgr)
    result = scanner.scan_path(target, scope=ScanScope.FULL if history else ScanScope.WORKING_TREE)

    exposures = ()
    if history:
        try:
            hist = analyze_git_history(
                scanner,
                target,
                max_commits=max_commits,
                working_tree_fingerprints={f.fingerprint for f in result.findings},
            )
            exposures = hist.exposures
            result = rebuild_scan_result(result, findings=enrich_findings_with_history(result.findings, exposures))
        except GitAnalysisError as exc:
            err_console.print(f"[red]Git error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

    if baseline:
        bpath = Path(baseline)
        if not bpath.exists():
            err_console.print(f"[red]Error:[/red] Baseline file not found: {bpath}")
            raise typer.Exit(code=2)
        try:
            store = BaselineStore.load(bpath)
        except BaselineLoadError as exc:
            err_console.print(f"[red]Baseline error:[/red] {exc}")
            raise typer.Exit(code=2) from exc
        applied, _ = store.apply_to_findings(result.findings)
        result = rebuild_scan_result(result, findings=applied)

    _persist_scan_best_effort(result, exposures=exposures)
    export_report(result, fmt, output_path=dest, exposures=exposures, rules=scanner.registry.rules)
    console.print(
        f"[green]Report exported:[/green] {dest.resolve()} "
        f"(format={fmt.value}, findings={result.summary.findings_count}, redacted=true)"
    )


@baseline_app.command(
    "create",
    help="Snapshot current findings into an HMAC-fingerprinted baseline file.",
    epilog=format_epilog("baseline"),
)
def baseline_create(
    path: str = typer.Argument(".", help="Target repository directory."),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Baseline JSON path."),
    reason: str = typer.Option("Initial reviewed repository baseline.", "--reason", help="Explicit written reason."),
    reviewed_by: str = typer.Option("", "--reviewed-by", help="Optional reviewer label."),
) -> None:
    target = Path(path).resolve()
    if not target.exists():
        err_console.print(f"[red]Error:[/red] Path does not exist: {target}")
        raise typer.Exit(code=2)
    if not reason.strip():
        err_console.print("[red]Error:[/red] --reason cannot be empty.")
        raise typer.Exit(code=2)

    state_dir = find_repo_state_dir(target)
    try:
        key_mgr = FingerprintKeyManager.load_or_create(state_dir)
    except FingerprintKeyError as exc:
        err_console.print(f"[red]Fingerprint key error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    scanner = SentinelScanner(key_manager=key_mgr)
    result = scanner.scan_path(target)
    store = BaselineStore.from_findings(result.findings, reason=reason, reviewed_by=reviewed_by)
    dest = Path(output) if output else (state_dir / "baseline.json")
    store.save(dest)
    console.print(
        f"[green]Baseline saved:[/green] {dest.resolve()} "
        f"({len(store.entries)} keyed HMAC entries; zero raw secrets stored)"
    )


@baseline_app.command("show", help="Inspect entries in a baseline JSON file.")
def baseline_show(
    file: str = typer.Option(".sentinel/baseline.json", "--file", help="Path to baseline JSON file."),
) -> None:
    src = Path(file)
    if not src.exists():
        err_console.print(f"[red]Error:[/red] Baseline file not found: {src}")
        raise typer.Exit(code=2)
    try:
        store = BaselineStore.load(src)
    except BaselineLoadError as exc:
        err_console.print(f"[red]Baseline error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    table = Table(title=f"Baseline ({len(store.entries)} entries) - {src}")
    table.add_column("Rule ID")
    table.add_column("File")
    table.add_column("Status")
    table.add_column("Reason")
    table.add_column("Reviewer", style="dim")
    for entry in store.entries:
        table.add_row(entry.rule_id, entry.file_path, entry.status.value, entry.reason, entry.reviewed_by or "-")
    console.print(table)


@rules_app.command(
    "list",
    help="List loaded credential signature rules.",
    epilog=format_epilog("rules"),
)
def rules_list(
    provider: Optional[str] = typer.Option(None, "--provider", help="Filter by provider name."),
    severity: Optional[str] = typer.Option(None, "--severity", help="Filter by default severity."),
    category: Optional[str] = typer.Option(None, "--category", help="Filter by category."),
) -> None:
    registry = RuleRegistry.load_from_directory()
    sev_filter = Severity(severity.lower()) if severity else None
    matched = registry.list_rules(provider=provider, category=category, severity=sev_filter)
    table = Table(title=f"SENTINEL Rules ({len(matched)} loaded)")
    table.add_column("Rule ID", style="bold", no_wrap=True)
    table.add_column("Provider")
    table.add_column("Category")
    table.add_column("Severity")
    table.add_column("Base Conf.")
    table.add_column("Title")
    for r in matched:
        style = _SEVERITY_STYLE.get(r.default_severity, "")
        table.add_row(
            r.rule_id,
            r.provider,
            r.category,
            f"[{style}]{r.default_severity.value}[/{style}]",
            r.base_confidence.value,
            r.title,
        )
    console.print(table)


@rules_app.command("show", help="Show full metadata and guidance for one rule ID.")
def rules_show(rule_id: str = typer.Argument(..., help="Exact rule ID (e.g. aws.access_key_id).")) -> None:
    registry = RuleRegistry.load_from_directory()
    rule = registry.get(rule_id)
    if rule is None:
        err_console.print(f"[red]Error:[/red] Unknown rule '{rule_id}'. Run 'sentinel rules list' to inspect IDs.")
        raise typer.Exit(code=2)
    console.print(
        Panel(
            f"[bold]{rule.title}[/bold] ({rule.rule_id})\n"
            f"Provider: {rule.provider} | Category: {rule.category} | "
            f"Default severity: {rule.default_severity.value} | Base confidence: {rule.base_confidence.value}\n\n"
            f"[bold]False-positive guidance:[/bold]\n{rule.false_positive_guidance.strip()}\n\n"
            f"[bold]Remediation:[/bold]\n{rule.remediation.strip()}\n\n"
            f"[bold]Expected context:[/bold] {', '.join(rule.expected_context) or 'Any'}",
            title="Rule Reference",
            border_style="green",
        )
    )


@app.command(
    help="Browse or search built-in documentation and security concepts.",
    epilog=format_epilog("docs"),
)
def docs(query: Optional[str] = typer.Argument(None, help="Topic ID or search keywords.")) -> None:
    if not query:
        table = Table(title="SENTINEL Built-In Documentation")
        table.add_column("Topic ID", style="bold", no_wrap=True)
        table.add_column("Category")
        table.add_column("Title")
        table.add_column("Summary")
        for topic in list_docs():
            table.add_row(topic.topic_id, topic.category, topic.title, topic.summary)
        console.print(table)
        console.print("\nTip: Run [bold]sentinel docs <topic_id>[/bold] or [bold]sentinel docs <keywords>[/bold].")
        return

    exact = get_doc(query)
    if exact:
        examples = "\n".join(f"  {ex}" for ex in exact.cli_examples)
        console.print(
            Panel(
                f"[bold]{exact.summary}[/bold]\n\n"
                f"{exact.body}\n\n"
                f"[bold]Why it matters:[/bold]\n{exact.why_it_matters}\n\n"
                f"[bold]Examples:[/bold]\n{examples}\n\n"
                f"[bold]Related:[/bold] {', '.join(exact.related_topics)}",
                title=f"{exact.title} ({exact.category})",
                border_style="green",
            )
        )
        return

    matches = search_docs(query)
    if not matches:
        console.print(f"[yellow]No documentation matched '{query}'.[/yellow] Run 'sentinel docs' to browse all topics.")
        return
    table = Table(title=f"Documentation matches for '{query}'")
    table.add_column("Topic ID", style="bold", no_wrap=True)
    table.add_column("Title")
    table.add_column("Summary")
    for topic in matches:
        table.add_row(topic.topic_id, topic.title, topic.summary)
    console.print(table)


@app.command(
    help="Check Python, Git, rule registry, and optional TUI readiness.",
    epilog=format_epilog("doctor"),
)
def doctor() -> None:
    table = Table(title="SENTINEL Environment Check")
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Details")

    table.add_row("Python", "[green]OK[/green]", platform.python_version())
    git_bin = shutil.which("git")
    table.add_row(
        "Git CLI",
        "[green]OK[/green]" if git_bin else "[yellow]WARN[/yellow]",
        git_bin or "Not found (working-tree scans still work; --history disabled).",
    )
    table.add_row(
        "Current Directory Git Repo",
        "[green]YES[/green]" if is_git_repository(Path.cwd()) else "[dim]NO[/dim]",
        str(Path.cwd()),
    )
    try:
        reg = RuleRegistry.load_from_directory()
        table.add_row("Rules Loaded", "[green]OK[/green]", f"{len(reg.rules)} rules from {default_rules_dir()}")
    except Exception as exc:
        table.add_row("Rules Loaded", "[red]ERROR[/red]", str(exc))

    try:
        import textual
        table.add_row("Interactive TUI (textual)", "[green]OK[/green]", f"textual {textual.__version__}")
    except ImportError:
        table.add_row("Interactive TUI (textual)", "[yellow]OPTIONAL[/yellow]", "pip install -e '.[cli,tui]'")

    console.print(table)


@app.command(
    help="Display active exclusions, entropy thresholds, and privacy settings.",
    epilog=format_epilog("config"),
)
def config() -> None:
    reg = RuleRegistry.load_from_directory()
    ent = EntropyConfig()
    payload = {
        "local_first": True,
        "external_uploads": False,
        "redaction_by_default": True,
        "fingerprint_algorithm": "HMAC-SHA256 (keyed)",
        "rules_directory": str(default_rules_dir()),
        "rules_loaded": len(reg.rules),
        "excluded_dirs": sorted(reg.exclusions.excluded_dirs),
        "excluded_extensions": sorted(reg.exclusions.excluded_extensions),
        "entropy_defaults": {
            "min_length": ent.min_length,
            "short_sample_length": ent.short_sample_length,
            "hex_threshold": ent.hex_threshold,
            "base64_threshold": ent.base64_threshold,
            "alphanumeric_threshold": ent.alphanumeric_threshold,
        },
        "state_directory": ".sentinel/",
        "baseline_default": ".sentinel/baseline.json",
    }
    console.print(Panel(json.dumps(payload, indent=2), title="Active SENTINEL Configuration", border_style="green"))


@app.command(
    help="Show detailed contextual help for any command.",
    epilog=format_epilog("help"),
)
def help(command: Optional[str] = typer.Argument(None, help="Command name to inspect.")) -> None:
    if not command:
        table = Table(title="SENTINEL Command Reference")
        table.add_column("Command", style="bold")
        table.add_column("Purpose")
        for name, info in COMMAND_HELP.items():
            table.add_row(name, info.purpose)
        console.print(table)
        console.print("\nTip: Run [bold]sentinel help <command>[/bold] for examples, options, errors, and output details.")
        return

    info = COMMAND_HELP.get(command.strip().lower())
    if info is None:
        err_console.print(f"[red]Unknown command '{command}'.[/red] Run 'sentinel help' to list valid commands.")
        raise typer.Exit(code=2)

    body = (
        f"[bold]Purpose:[/bold] {info.purpose}\n\n"
        f"[bold]Description:[/bold]\n{info.description}\n\n"
        f"[bold]Usage:[/bold] {info.usage}\n\n"
        f"[bold]Arguments:[/bold]\n" + "\n".join(f"  {a}" for a in info.arguments) + "\n\n"
        f"[bold]Options:[/bold]\n" + "\n".join(f"  {o}" for o in info.options) + "\n\n"
        f"[bold]Examples:[/bold]\n" + "\n".join(f"  {e}" for e in info.examples) + "\n\n"
        f"[bold]Expected output:[/bold]\n{info.expected_output}\n\n"
        f"[bold]Common errors:[/bold]\n" + "\n".join(f"  - {c}" for c in info.common_errors) + "\n\n"
        f"[bold]Related commands:[/bold] {', '.join(info.related)}"
    )
    console.print(Panel(body, title=f"sentinel {info.name}", border_style="green"))


@app.command(
    help="Launch the interactive terminal interface.",
    epilog=format_epilog("tui"),
)
def tui(
    path: str = typer.Argument(".", help="Initial repository path."),
    onboarding: bool = typer.Option(False, "--onboarding", help="Launch first-run onboarding guide."),
) -> None:
    _start_tui(Path(path).resolve(), start_onboarding=onboarding)


def entrypoint() -> None:
    """Console script entry point registered in pyproject.toml."""
    app()


if __name__ == "__main__":
    entrypoint()
