"""Structured, comprehensive help metadata for every SENTINEL command."""

from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class CommandHelp:
    name: str
    purpose: str
    description: str
    usage: str
    arguments: tuple[str, ...]
    options: tuple[str, ...]
    examples: tuple[str, ...]
    expected_output: str
    common_errors: tuple[str, ...]
    related: tuple[str, ...]


COMMAND_HELP: dict[str, CommandHelp] = {
    "scan": CommandHelp(
        name="scan",
        purpose="Scan a file, directory, staged diff, or Git history for exposed credentials.",
        description=(
            "Runs SENTINEL's multi-signal detection engine (modular signatures, "
            "Shannon entropy, context analysis, and Python AST inspection). "
            "All detected values are redacted by default. Exit code is 0 when "
            "no blocking findings exist, 1 when findings meet --fail-on, and 2 on error."
        ),
        usage="sentinel scan [PATH] [OPTIONS]",
        arguments=("PATH  Target file or repository directory (defaults to '.').",),
        options=(
            "--history              Include Git commit history forensics.",
            "--staged               Scan only staged Git diff additions.",
            "--unstaged             Scan only unstaged Git diff additions.",
            "--max-commits INT      Maximum commits to inspect with --history (default: 500).",
            "--baseline PATH        Apply a reviewed baseline JSON file.",
            "--format, -f FORMAT    table | json | sarif | markdown | html.",
            "--output, -o PATH      Save formatted report output to a file.",
            "--fail-on LEVEL        none | low | medium | high | critical (default: high).",
            "--include-suppressed   Show baseline-suppressed findings in output.",
            "--no-ast               Disable Python AST literal inspection.",
        ),
        examples=(
            "sentinel scan .",
            "sentinel scan . --staged",
            "sentinel scan . --history --max-commits 200",
            "sentinel scan . --format sarif --output sentinel-report.sarif",
            "sentinel scan . --baseline .sentinel/baseline.json --fail-on critical",
        ),
        expected_output=(
            "Summary counts (files scanned, skipped binary/size/excluded, elapsed time), "
            "a table or structured report of redacted findings with severity and confidence, "
            "plus safe recommended next actions."
        ),
        common_errors=(
            "Path does not exist -> verify the directory path or quote paths containing spaces.",
            "Not a Git repository -> --history/--staged/--unstaged require a Git repo.",
            "Unknown format -> use one of: table, json, sarif, markdown, html.",
        ),
        related=("report", "baseline", "rules", "docs"),
    ),
    "report": CommandHelp(
        name="report",
        purpose="Generate a redacted security report file in JSON, SARIF, Markdown, or HTML.",
        description=(
            "Runs a real scan against PATH (optionally including Git history and "
            "applying a baseline) and writes a shareable report with secrets redacted "
            "and untrusted repository text escaped in HTML."
        ),
        usage="sentinel report [PATH] --format FORMAT --output FILE",
        arguments=("PATH  Target file or repository directory (defaults to '.').",),
        options=(
            "--format, -f FORMAT  json | sarif | markdown | html (default: html).",
            "--output, -o PATH    Destination report path (default: sentinel-report.<ext>).",
            "--history            Include Git commit history exposures.",
            "--max-commits INT    Maximum commits for --history (default: 500).",
            "--baseline PATH      Apply reviewed baseline statuses before export.",
        ),
        examples=(
            "sentinel report . --format html --output sentinel-report.html",
            "sentinel report . --format sarif --output sentinel-report.sarif",
            "sentinel report . --format markdown --output audit.md --history",
        ),
        expected_output="Confirmation with the saved report path, format, and finding count.",
        common_errors=(
            "Permission denied -> write to a writable directory outside protected system paths.",
            "Invalid format -> choose json, sarif, markdown, or html.",
        ),
        related=("scan", "baseline", "docs"),
    ),
    "baseline": CommandHelp(
        name="baseline",
        purpose="Create or inspect a reviewed baseline storing keyed HMAC fingerprints only.",
        description=(
            "Baselines record human triage decisions (such as accepted risk or false "
            "positives) alongside mandatory written explanations — never raw secrets. "
            "Used by CI scans to focus on newly introduced exposures."
        ),
        usage="sentinel baseline <create|show> [OPTIONS]",
        arguments=("COMMAND  'create' to snapshot current findings, 'show' to inspect entries.",),
        options=(
            "--output, -o PATH   Baseline JSON file path (default: .sentinel/baseline.json).",
            "--file PATH         Existing baseline JSON path for 'show'.",
            "--reason TEXT       Written explanation recorded for each entry.",
            "--reviewed-by NAME  Optional reviewer label.",
        ),
        examples=(
            "sentinel baseline create . --reason 'Initial legacy audit snapshot'",
            "sentinel baseline show --file .sentinel/baseline.json",
        ),
        expected_output="Count of recorded HMAC entries and confirmation that no raw secrets were stored.",
        common_errors=(
            "Empty reason -> SENTINEL requires an explicit reason before suppressing findings.",
            "Baseline not found -> run 'sentinel baseline create .' first.",
        ),
        related=("scan", "docs", "config"),
    ),
    "rules": CommandHelp(
        name="rules",
        purpose="List and inspect modular YAML credential detection rules.",
        description=(
            "Displays loaded provider and generic credential signatures, default "
            "severities, base confidence levels, false-positive guidance, and "
            "remediation advice directly from rules/."
        ),
        usage="sentinel rules <list|show> [ARGS/OPTIONS]",
        arguments=("RULE_ID  Unique rule identifier (for 'rules show').",),
        options=(
            "--provider NAME  Filter by provider (e.g. aws, github, google, slack, stripe).",
            "--severity LEVEL Filter by default severity.",
            "--category NAME  Filter by credential category.",
        ),
        examples=(
            "sentinel rules list",
            "sentinel rules list --provider aws",
            "sentinel rules show github.personal_access_token",
        ),
        expected_output="Formatted rule table or full metadata and remediation guidance for one rule.",
        common_errors=("Rule not found -> run 'sentinel rules list' to check exact rule IDs.",),
        related=("docs", "scan", "config"),
    ),
    "docs": CommandHelp(
        name="docs",
        purpose="Search and read SENTINEL's built-in documentation and security concepts.",
        description=(
            "Covers installation, scanning, detection methods, Shannon entropy, "
            "confidence vs severity, false positives, Git historical exposure, "
            "secret rotation, baselines, reporting, CI/CD, and troubleshooting."
        ),
        usage="sentinel docs [TOPIC_OR_QUERY]",
        arguments=("TOPIC_OR_QUERY  Optional topic ID or search keywords.",),
        options=("No required options; omit argument to list all available topics.",),
        examples=(
            "sentinel docs",
            "sentinel docs shannon_entropy",
            "sentinel docs git history rotation",
        ),
        expected_output="List of topics, ranked search matches, or the full formatted documentation entry.",
        common_errors=("No matching topic -> try broader keywords or run 'sentinel docs' to browse all.",),
        related=("help", "tui", "doctor"),
    ),
    "doctor": CommandHelp(
        name="doctor",
        purpose="Verify Python, Git, rule definitions, local state, and TUI readiness.",
        description=(
            "Runs non-destructive local diagnostics and suggests fixes for missing "
            "prerequisites such as Git or optional interface dependencies."
        ),
        usage="sentinel doctor",
        arguments=("None.",),
        options=("None.",),
        examples=("sentinel doctor",),
        expected_output="Pass/warn table covering Python version, Git CLI, rules count, and Textual TUI.",
        common_errors=("Git not found -> install Git or scan working trees without --history.",),
        related=("config", "docs", "scan"),
    ),
    "config": CommandHelp(
        name="config",
        purpose="Display active exclusions, entropy thresholds, and privacy defaults.",
        description=(
            "Shows the effective configuration loaded from rules/exclusions/defaults.yaml, "
            "EntropyConfig defaults, and local-first storage locations."
        ),
        usage="sentinel config",
        arguments=("None.",),
        options=("None.",),
        examples=("sentinel config",),
        expected_output="Structured overview of excluded directories, extensions, thresholds, and state paths.",
        common_errors=("Rules directory missing -> run inside the repository or reinstall editable package.",),
        related=("doctor", "rules", "docs"),
    ),
    "tui": CommandHelp(
        name="tui",
        purpose="Launch the interactive terminal interface and optional first-run onboarding.",
        description=(
            "Running 'sentinel' with no arguments opens this interactive home screen "
            "automatically in a terminal. Provides guided workflows, evidence inspection, "
            "progressive disclosure, keyboard shortcuts, and searchable built-in docs."
        ),
        usage="sentinel tui [PATH] [--onboarding]",
        arguments=("PATH  Initial repository path (defaults to current directory).",),
        options=("--onboarding  Start directly in the interactive first-run onboarding guide.",),
        examples=("sentinel", "sentinel tui .", "sentinel tui --onboarding"),
        expected_output="Full-screen Textual terminal interface with contextual footer shortcuts.",
        common_errors=(
            "Non-interactive terminal -> use subcommands like 'sentinel scan .' when piping output.",
            "Missing textual -> install with pip install -e '.[cli,tui]'.",
        ),
        related=("scan", "docs", "help"),
    ),
    "help": CommandHelp(
        name="help",
        purpose="Show detailed contextual help for any SENTINEL command.",
        description=(
            "Displays purpose, description, syntax, arguments, options, examples, "
            "expected output, common errors, and related commands."
        ),
        usage="sentinel help [COMMAND]",
        arguments=("COMMAND  Command name such as scan, report, baseline, rules, docs, doctor, config, tui.",),
        options=("None.",),
        examples=("sentinel help", "sentinel help scan", "sentinel help baseline"),
        expected_output="Structured manual page for the selected command or a full command index.",
        common_errors=("Unknown command -> run 'sentinel help' to list valid commands.",),
        related=("docs", "tui"),
    ),
}


def format_epilog(command_name: str) -> str:
    """Short example footer appended to Typer's built-in --help output."""
    info = COMMAND_HELP.get(command_name)
    if not info:
        return ""
    ex = "  |  ".join(info.examples[:2])
    rel = ", ".join(info.related)
    return f"Examples: {ex}  |  Related: {rel}  |  More: sentinel help {command_name}"
