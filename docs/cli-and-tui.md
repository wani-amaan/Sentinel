# CLI and Interactive TUI Reference

SENTINEL is terminal-based and ships two interfaces powered by the exact same engine, YAML rules, HMAC keys, and SQLite history database:

- **Interactive TUI** (Textual, runs inside your terminal): launch with ```sentinel``` (no subcommand).
- **Scriptable CLI** (Typer + Rich): pass explicit subcommands for plain output, scripts, and CI.

## Interactive TUI Screens

| Key | Screen | Capabilities |
| --- | --- | --- |
| `s` | Scan Repository & Persistent History | Working tree, exact Git index, and full Git history scans on background worker threads with live progress, reliable cancellation, button lockout/restoration, and persistent Scan History table (`.sentinel/sentinel.db`). |
| `f` | Findings & Exposure Inspector | Search box, 2-row compact filter bar (`Findings` / `Historical Deleted` / `Hide Suppressed` and `All` / `Critical` / `High` / `Medium` / `Low`), detection methods, confidence heuristic note, redacted snippet, commit timeline, related fingerprints, and custom-reason triage (`Confirm`, `False Pos.`, `Accept Risk`, `Resolved`). |
| `d` | Built-in Documentation | 14 offline security concept guides. |
| `r` | Rules Explorer | Browse all 18 loaded YAML detection rules. |
| `e` | Export Redacted Report | Export HTML, Markdown, JSON, or SARIF with `sanitize_report_basename()` traversal protection. |
| `o` | First-Run Onboarding | 6-step skippable walkthrough. |
| `?` | Keyboard Shortcuts | Centered shortcut modal (`Esc` closes). |
| `q` | Quit | Exit safely. |

### Terminal Display & Responsiveness

- Single brand bar (no duplicate header), `NO_COLOR` CSS support, high-contrast forest-green DataTable cursor, and matching sage-green/gray scrollbars.
- `HomeScreen` automatically stacks vertically into `.narrow` compact mode below 108 columns, and `FindingsScreen` uses a 2-row filter bar so narrow terminals (~80-95 cols) remain usable.
- On Windows PowerShell 5.1, CLI panel/table titles use pure ASCII `-` separators to avoid `?` glyph issues.

## Scriptable CLI Commands

```bash
# Scans (mutually exclusive: choose one of --staged, --unstaged, or --history)
sentinel scan <target>
sentinel scan <target> --staged
sentinel scan <target> --unstaged
sentinel scan <target> --history --max-commits 200
sentinel scan <target> --fail-on high --baseline .sentinel/baseline.json
sentinel scan <target> --include-suppressed --no-ast --format json

# Reports
sentinel report <target> --format html --output sentinel-report.html
sentinel report <target> --format markdown --output sentinel-report.md
sentinel report <target> --format json --output sentinel-report.json
sentinel report <target> --format sarif --output sentinel.sarif
sentinel report <target> --history --format html --output audit-history.html

# Baselines, rules, and offline docs
sentinel baseline create <target> --reason "Reviewed synthetic fixtures" --reviewed-by "name"
sentinel baseline show .sentinel/baseline.json
sentinel rules list
sentinel docs
sentinel docs false_positives
```

## Exit Codes

- `0`: Clean scan or below `--fail-on` threshold.
- `1`: Findings met or exceeded `--fail-on`.
- `2`: Usage or fail-closed safety error (conflicting flags, missing/corrupt HMAC key with populated baseline, invalid/corrupt baseline, or Git error).
