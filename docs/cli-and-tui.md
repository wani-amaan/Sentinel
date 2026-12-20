# CLI and Interactive TUI

Run `sentinel` inside `.venv` (or activate `.\.venv\Scripts\Activate.ps1`):

    .\.venv\Scripts\sentinel.exe

Running `sentinel` with no arguments in an interactive terminal launches the Textual TUI workspace (home screen, 6-step skippable onboarding, live scan screen with cancellation, findings review with progressive disclosure `t`, rule browser, searchable docs, report exports, and `?` shortcut reference).

## Core CLI Commands

    sentinel scan .
    sentinel scan . --staged --fail-on high
    sentinel scan . --history --max-commits 500
    sentinel scan . --format sarif --output sentinel-report.sarif
    sentinel scan . --baseline .sentinel/baseline.json

    sentinel report . --format html --output sentinel-report.html
    sentinel baseline create . --output .sentinel/baseline.json
    sentinel baseline show .sentinel/baseline.json

    sentinel rules list
    sentinel rules show aws.access_key_id

    sentinel docs
    sentinel docs shannon_entropy
    sentinel help scan
    sentinel doctor
    sentinel config
    sentinel tui

## Exit Codes

- `0` — Scan completed with no findings at or above `--fail-on`.
- `1` — Findings at or above `--fail-on` detected.
- `2` — Operational or usage error (invalid path, unreadable repository, etc.).
