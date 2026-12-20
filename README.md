<div align="center">

# SENTINEL

### Know what you've exposed. Detect. Understand. Prevent.

**Local-first secret detection, Git exposure forensics, and guided remediation - with zero code uploads.**

[![CI](https://github.com/wani-amaan/Sentinel/actions/workflows/sentinel.yml/badge.svg)](https://github.com/wani-amaan/Sentinel/actions/workflows/sentinel.yml)
[![Tests](https://img.shields.io/badge/tests-63%20passed-1b5e43)](tests/)
[![Rules](https://img.shields.io/badge/YAML%20rules-18-1b5e43)](docs/rules.md)
[![Python](https://img.shields.io/badge/python-3.14%20tested-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Privacy](https://img.shields.io/badge/privacy-local--first%20%7C%20zero%20uploads-1b5e43)](#security--privacy-model)
[![Interface](https://img.shields.io/badge/interface-CLI%20%2B%20TUI-1b5e43)](#usage-guide)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-4b5563)](#installation)
[![License](https://img.shields.io/badge/license-LICENSE-4b5563)](LICENSE)

</div>

---

## Overview

**SENTINEL** is an independent, local-first security tool that scans source trees, exact Git staged indexes, and full Git commit history to detect exposed credentials, explain *why* they were flagged, track whether deleted secrets still live in Git history, and export **redacted** audit reports.

Everything runs locally on your machine. **No source code, diffs, commits, or raw secret values are uploaded anywhere**, and raw secrets are never stored in SENTINEL's database, baseline, or reports.

SENTINEL offers two interfaces powered by the exact same engine:
- **Interactive TUI** (runs *inside* your terminal via Textual) - ideal for exploration, scanning, inspecting deleted Git history, triaging findings, and reading built-in docs without memorizing flags.
- **Scriptable CLI** (classic terminal subcommands) - ideal for automation, pre-commit checks, and CI pipelines.

---

## Key Capabilities

- **18 Modular YAML Detection Rules** - provider signatures and generic rules under `rules/providers/` and `rules/generic/`, paired with exclusion/placeholder policies under `rules/exclusions/defaults.yaml` (see [`docs/rules.md`](docs/rules.md)).
- **Multi-Signal Detection Engine** - combines signature matching, Shannon entropy, surrounding context analysis, multiline private-key (PEM) detection, and Python AST inspection.
- **True Git Index Staged Scanning** - inspects the *exact staged blobs* via `git diff --cached --name-status -z --find-renames`, `git cat-file -s :<path>`, and `git show :<path>`. Accurately catches staged secrets even if later removed from the working tree, ignores unstaged edits to already-staged files, and handles renames and deletions safely.
- **Git History Forensics & Exposure Lifecycle** - distinguishes `current_only`, `current_and_historical`, `historical_deleted`, `reappeared`, `staged_index`, and `unstaged_diff`. Explicitly reminds investigators that **deleting a secret from code does NOT revoke it** (`UNVERIFIED` offline).
- **Persistent SQLite Scan History** - stores redacted scan metadata, findings, and Git exposures locally in `.sentinel/sentinel.db` using Python's stdlib `sqlite3` (5 tables matching `apps/api/database.py` 1:1).
- **Hardened HMAC-SHA256 Fingerprinting** - tracks recurring exposures and triage decisions via `.sentinel/fingerprint.key` without storing raw secrets. Redacts key material from `repr`/`str`, writes atomically (`0o600`), validates corrupt/empty files, and refuses to silently regenerate a key when `baseline.json` already contains entries.
- **Interactive Triage & Baseline Management** - filter by search text, severity, and suppression status; inspect detection signals, confidence heuristics, commit timelines, and related fingerprints; require written reasons before marking `False Positive`, `Accepted Risk`, or `Resolved`.
- **Redacted Reporting** - exports `HTML`, `Markdown`, `JSON`, and `SARIF` reports with strict filename validation to block path traversal and reserved Windows filenames.
- **Built-in Offline Learning** - ships 14 offline concept guides accessible right inside the CLI and TUI (`sentinel docs`).
- **Strict Summary Integrity** - single-source-of-truth severity/count helpers guarantee displayed totals always match the loaded findings across working tree, staged, history, baseline filtering, and SQLite reload.

---

## Requirements

- **Python** (verified on Python `3.14.2`)
- **Git** (required for `--staged`, `--unstaged`, and `--history` scans; optional for plain working-tree folder scans)
- **Windows PowerShell 5.1+ / Windows Terminal**, macOS Terminal, or Linux shell
- Optional: **Node.js** only if you explore the untouched `apps/web/` frontend directory

---

## Installation

### Windows (PowerShell)

```powershell
# 1. Clone the repository
git clone https://github.com/wani-amaan/Sentinel.git
cd Sentinel

# 2. Create and use a dedicated virtual environment
python -m venv .venv

# 3. Install SENTINEL in editable mode inside .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e .

# 4. Verify installation
.\.venv\Scripts\sentinel.exe --help
```

> **Tip:** To run `sentinel` directly without typing `.\.venv\Scripts\`, activate the virtual environment in your current PowerShell session:
>
> ```powershell
> .\.venv\Scripts\Activate.ps1
> sentinel --help
> ```

### macOS / Linux (Bash / Zsh)

```bash
git clone https://github.com/wani-amaan/Sentinel.git
cd Sentinel

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .

sentinel --help
```

---

## Quick Start

### 1. Launch the Interactive Terminal UI (TUI)

Run `sentinel` with no subcommand from inside the repository you want to inspect:

```powershell
# From the Sentinel repo folder (Windows)
.\.venv\Scripts\sentinel.exe
```

*(If `.venv` is activated, just run `sentinel`.)*

Because SENTINEL defaults its initial workspace to your current working directory (`cwd`), launching it inside a project folder immediately detects whether Git is initialized. You can also type **any** folder path into the path box on the **Scan Repository & Persistent History** screen.

> **Important for target repos:** Scanning a folder creates `<repo>/.sentinel/fingerprint.key` and `<repo>/.sentinel/sentinel.db`. Always add `.sentinel/` to that repository's `.gitignore` before committing so you never commit your local HMAC key or scan history database.

### 2. Run Your First CLI Scans

```powershell
# Scan the current working tree (works on both Git and non-Git folders)
sentinel scan .

# Scan a specific folder and fail CI if HIGH or CRITICAL findings exist
sentinel scan "C:\path	o\project" --fail-on high

# Scan exact staged Git index blobs before running git commit
sentinel scan "C:\path	o\project" --staged

# Scan working tree + Git commit history for active & deleted exposures
sentinel scan "C:\path	o\project" --history

# Scan unstaged working-tree diff only
sentinel scan "C:\path	o\project" --unstaged
```

---

## Usage Guide

### Interactive TUI Screens & Shortcuts

| Key | Screen / Action | What It Does |
| --- | --- | --- |
| `s` | Scan Repository & Persistent History | Scan working tree, exact Git index, or full Git history with live background progress & cancel; browse/reload past scans from `.sentinel/sentinel.db`. |
| `f` | Findings & Exposure Inspector | Filter/search findings, switch between **Findings** and **Historical Deleted** tabs, inspect evidence/signals/timelines, and record triaged decisions with required reasons. |
| `d` | Built-in Documentation | Read 14 offline security guides directly inside the terminal. |
| `r` | Rules Explorer | Browse all 18 loaded YAML detection rules, severities, and confidence settings. |
| `e` | Export Redacted Report | Export HTML, Markdown, JSON, or SARIF reports with safe filename checks. |
| `o` | First-Run Onboarding | Guided walkthrough of SENTINEL workflows and core concepts. |
| `?` | Keyboard Shortcuts | Open the centered shortcut reference modal (`Esc` to close). |
| `q` | Quit | Exit SENTINEL safely. |

> **Display note:** For the best TUI experience, maximize your terminal window (`120x35` or larger). Narrow windows (~80-95 columns) remain usable but may wrap CLI hints or scroll button rows horizontally.

### CLI Command Reference

#### Scanning

```bash
sentinel scan <target>                         # Working tree scan (table output)
sentinel scan <target> --staged                # Exact Git index blobs (cannot combine with --unstaged/--history)
sentinel scan <target> --unstaged              # Unstaged Git diff only
sentinel scan <target> --history               # Working tree + Git commit history
sentinel scan <target> --history --max-commits 200
sentinel scan <target> --fail-on high          # Non-zero exit on high/critical findings
sentinel scan <target> --baseline .sentinel/baseline.json
sentinel scan <target> --include-suppressed    # Include baseline-suppressed findings
sentinel scan <target> --no-ast                # Disable Python AST / entropy inspection
sentinel scan <target> --format json           # Machine-readable output
```

#### Reporting

```bash
sentinel report <target> --format html --output sentinel-report.html
sentinel report <target> --format markdown --output sentinel-report.md
sentinel report <target> --format json --output sentinel-report.json
sentinel report <target> --format sarif --output sentinel.sarif
sentinel report <target> --history --format html --output audit-history.html
```

#### Baselines, Rules & Docs

```bash
# Create or inspect a reviewed baseline (uses HMAC fingerprints, never raw secrets)
sentinel baseline create <target> --reason "Reviewed synthetic test fixtures" --reviewed-by "your-name"
sentinel baseline show .sentinel/baseline.json

# Explore detection rules & offline docs
sentinel rules list
sentinel docs
sentinel docs false_positives
```

#### Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Scan completed cleanly (or below `--fail-on` threshold). |
| `1` | Findings met or exceeded the requested `--fail-on` severity threshold. |
| `2` | Usage or fail-closed safety error (conflicting flags, missing/corrupt HMAC key with populated baseline, invalid/corrupt baseline, or Git error). |

---

## Scanning Non-Git Folders

You **do not** need Git to use SENTINEL:
- **Working Tree scans** (`Scan Working Tree` in TUI or `sentinel scan <folder>`) inspect every eligible file normally.
- Git-only operations (`Scan Staged Index`, `Scan With Git History`, `--staged`, `--unstaged`, `--history`) require a Git repository and return a clear error if run on a non-Git folder.

---

## Security & Privacy Model

- **Zero Uploads:** No telemetry, no cloud calls, no remote secret validation.
- **No Raw Secret Persistence:** Raw matched strings are redacted in memory before display, reporting, or SQLite storage.
- **HMAC-SHA256 Fingerprinting:** Findings are correlated across scans and commits using a per-repository secret key stored at `.sentinel/fingerprint.key`.
  - Key bytes are redacted from `__repr__` and `__str__`.
  - Keys are written atomically with `0o600` POSIX permissions (on Windows, NTFS user ACLs govern access).
  - Corrupt, empty, symlink, or directory key paths fail closed with `FingerprintKeyError`.
  - Missing keys will **not** be silently regenerated if `.sentinel/baseline.json` already has entries (preventing silent invalidation of existing suppressions).
- **Strict Baseline Loading:** Empty, corrupt, or invalid-schema `baseline.json` files raise `BaselineLoadError` instead of being silently overwritten.
- **Safe Subprocess & Report Handling:** Git commands run with `shell=False` and NUL-delimited parsing (`-z`). Report export filenames block path traversal (`..`, `/`, `\`), invalid characters, and reserved Windows device names (`CON`, `NUL`, `COM1-9`, `LPT1-9`).
- **Deletion != Revocation:** Removing a secret from current files never erases Git history or revokes a leaked credential. Offline scans always report revocation status as `UNVERIFIED`.

---

## Repository Structure

```text
Sentinel/
|-- apps/
|   |-- cli/              # Typer + Rich scriptable CLI (`sentinel` subcommands)
|   |-- tui/              # Textual interactive terminal UI (default `sentinel`)
|   |-- api/              # FastAPI + SQLAlchemy + Alembic layer (optional, untouched in Phase 6)
|   `-- web/              # Next.js web frontend (optional, untouched in Phase 6)
|-- packages/
|   |-- shared/           # Models, ExposureStatus, summary invariants, HMAC key manager
|   |-- detectors/        # YAML rule loader, signature/entropy/context/AST detectors
|   |-- engine/           # Core scanner orchestrating multi-signal analysis
|   |-- git_analysis/     # True Git index scanner, diff scanner, history forensics
|   |-- intelligence/     # Baseline store, SQLite ScanHistoryStore, 14 offline docs, guidance
|   |-- reporting/        # Redacted HTML, Markdown, JSON, and SARIF exporters
|   `-- integrations/     # Hook integration utilities
|-- rules/
|   |-- providers/        # Cloud, token, and private-key YAML rules
|   |-- generic/          # Generic credential assignment & secret rules
|   `-- exclusions/       # Exclusion and placeholder policies (`defaults.yaml`)
|-- docs/                 # Detailed rule catalog & reference documentation
|-- scripts/              # Synthetic benchmark (`scripts/benchmark.py`)
|-- tests/                # Unit and integration test suites (63 tests)
|-- .github/workflows/    # CI workflow (`sentinel.yml`)
|-- .pre-commit-hooks.yaml
|-- PROJECT_STATUS.md     # Phase-by-phase progress & verification log
`-- pyproject.toml
```

---

## Verification & Benchmark Results

All metrics below are from actual local verification runs (Python `3.14.2`, Windows PowerShell 5.1):

| Check | Command | Actual Result |
| --- | --- | --- |
| Test suite | `.\.venv\Scripts\python.exe -m pytest -v` | **63 passed**, 1 harmless warning (`StarletteDeprecationWarning`) in `21.95s` |
| Self-scan (`apps/`) | `.\.venv\Scripts\sentinel.exe scan apps --fail-on high` | **32/32** files scanned, **0** findings, exit code `0` (`0.246s`) |
| Self-scan (`packages/`) | `.\.venv\Scripts\sentinel.exe scan packages --fail-on high` | **20/20** files scanned, **0** findings, exit code `0` (`0.162s`) |
| Synthetic benchmark | `.\.venv\Scripts\python.exe scripts/benchmark.py` | **18 files** (10 pos, 8 neg) in `0.0635s` (`283.65 files/s`), **10/10** exact rule hits |

Benchmark scoring breakdown:
- **All findings:** `precision = 0.9091`, `recall = 1.0`, `f1 = 0.9524` (1 low-confidence FP: `neg/placeholder.env`)
- **Actionable (Medium/High):** `precision = 1.0`, `recall = 1.0`, `f1 = 1.0`

*(Why self-scan `apps` and `packages` instead of root? Scanning the `Sentinel` repo root flags SENTINEL's own YAML regex rule definitions in `rules/providers/private_keys.yaml` and deliberately synthetic test/benchmark strings in `tests/` and `scripts/benchmark.py`. We intentionally do not exclude `tests/` by default so real user repositories don't hide leaked credentials inside test suites.)*

---

## Troubleshooting

- **`.\.venv\Scripts\sentinel.exe : The term ... is not recognized`**
  Make sure your PowerShell prompt is inside the `Sentinel` folder (`Set-Location "C:\path	o\Sentinel"`), or activate the venv first.
- **`Fingerprint key error` on scan**
  Check that `<repo>/.sentinel/fingerprint.key` is readable and not empty/corrupted. If you intentionally deleted an old baseline and want to start fresh, remove or archive the old `.sentinel/baseline.json` before creating a new key.
- **Unusual findings when scanning SENTINEL itself**
  Expected - `rules/providers/private_keys.yaml` contains key-header regexes, and `tests/` + `scripts/benchmark.py` contain synthetic fixtures. Scan `apps` and `packages` to check production code cleanly.
- **Finding appears in `Historical Deleted` after removing it from your files**
  Expected - removing a line from your current working tree does not rewrite Git history or revoke the credential. Verify locally whether the value was a real secret (rotate/revoke immediately) or a harmless mock/placeholder.
- **Prevent committing local SENTINEL state in other projects**
  Add `.sentinel/` to the target repository's `.gitignore`.

---

## Known Limitations

- **Offline revocation status:** Offline operation cannot contact cloud/API providers, so credential revocation status is always reported as `UNVERIFIED` by design (zero-upload guarantee).
- **Windows ACL enforcement:** On Windows, `.sentinel/fingerprint.key` applies best-effort user-only NTFS ACLs via `icacls` (`(R,W)`); restricted corporate environments that block `icacls` fall back to default user-directory permissions.
- **Large history hunks:** Multiline scanning in Git history buffers contiguous same-change-type diff hunks in streaming chunks of 2,000 lines / 256 KB with an 80-line overlap (up to 16 KB) on mid-hunk flushes so large commits never split a multiline secret to keep scans fast and bounded.
- **Conservative placeholder matching:** Common mock prefixes (including `test-*-key`, `demo-*-token`, `your-*`, `replace-with-*`) are demoted to `LOW` confidence rather than silently suppressed, so real leaked keys inside test files can never hide.

---

## Contributing & Status

- Project status and phase history: [`PROJECT_STATUS.md`](PROJECT_STATUS.md)
- Detection rule catalog: [`docs/rules.md`](docs/rules.md)
- Run tests before submitting changes: `.\.venv\Scripts\python.exe -m pytest -v`
- Never commit real credentials or `.sentinel/` state files.

---

## License

See [`LICENSE`](LICENSE) for full copyright and licensing terms.
