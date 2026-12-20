# Testing & Verification

## Running Checks

```powershell
# Full unit + integration test suite (Windows PowerShell)
.\.venv\Scripts\python.exe -m pytest -v

# Clean self-scans (CI scans apps and packages separately)
.\.venv\Scripts\sentinel.exe scan apps --fail-on high
.\.venv\Scripts\sentinel.exe scan packages --fail-on high

# Synthetic benchmark (runtime-assembled fixtures; no literal secrets committed)
.\.venv\Scripts\python.exe scripts/benchmark.py
```

*(Why not self-scan the repo root? The root contains SENTINEL's own private-key YAML rule regexes in `rules/providers/private_keys.yaml` and synthetic test/benchmark strings under `tests/` and `scripts/benchmark.py`.)*

## Latest Verified Results (Phase 7)

- **Pytest suite:** **62 passed**, 1 harmless warning (`StarletteDeprecationWarning`) in `19.96s` (Python `3.14.2`, pytest `9.2.0`).
  - Includes `tests/integration/test_phase6_trust_and_tui.py` (10 tests: summary invariants, HMAC key redaction & no silent regen, corrupt baseline errors, SQLite restart persistence + SQLAlchemy schema match, `scan_git_index` edge cases, Git history deleted/reappeared classification, `suggest_next_actions`, `sanitize_report_basename`, CLI conflicting flags & missing key exit 2, and Textual Pilot end-to-end flow).
  - Includes `tests/integration/test_phase7_polish.py` (4 tests: `test-*-key` placeholder demotion without hiding, safe Windows ACL helper, contiguous added-hunk multiline Git history scan, and narrow `80x30` TUI rendering).
- **Self-scans:**
  - `apps/`: **32/32** files scanned, **0** findings, exit code `0` (`0.246s`).
  - `packages/`: **20/20** files scanned, **0** findings, exit code `0` (`0.162s`).
- **Synthetic benchmark (`scripts/benchmark.py`):** 18 files (10 positive, 8 negative) in `0.0635s` (`283.65 files/s`), **10/10** exact rule hits.
  - All findings: `precision=0.9091`, `recall=1.0`, `f1=0.9524` (1 low-conf FP: `neg/placeholder.env`).
  - Actionable (M/H): `precision=1.0`, `recall=1.0`, `f1=1.0`.
- **Live real-world validation:** Verified against the external `BorderLess` repo (working tree `.env.local` caught as `current_only`, staged index accurate, 4 deleted historical placeholders caught with full commit timelines).
