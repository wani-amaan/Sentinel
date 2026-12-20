# Testing and Benchmarking

## Automated Test Suite

Run the full Python test suite inside `.venv`:

    .\.venv\Scripts\python.exe -m pytest -v

Latest verified run: **48 passed, 1 harmless Starlette deprecation warning** (`httpx` vs `httpx2` in `fastapi.testclient`) in **8.18s** on Python 3.14.2 / pytest 9.2.0.

Coverage spans:
- Unit tests: shared redaction & HMAC fingerprinting, Shannon entropy, context analysis, Python AST, signature rules, baselines & built-in education, reporting exporters (including HTML XSS escaping), pre-commit hook helper.
- Integration tests: filesystem scanner & cancellation, Git forensics, CLI commands, Textual/API end-to-end flow, Alembic migrations (`upgrade head` -> metadata equality -> `downgrade base` -> `upgrade head`), and security regressions (verifying raw synthetic secrets never appear in scan outputs, exports, or SQLite database bytes, and Git handling avoids shell execution).

## Web Console Verification

    Push-Location apps\web
    npm run typecheck
    npm run build
    Pop-Location

Latest verified run: **Next.js 16.5.3 (Turbopack)** typecheck and production build succeeded with **0 errors**.

## Synthetic Accuracy Benchmark

Run the synthetic benchmark (all credential-like samples are assembled dynamically in a temporary directory — zero raw tokens stored on disk):

    .\.venv\Scripts\python.exe scripts/benchmark.py

Latest measured output (2026-12-20):

- Corpus: **18 files** (10 positive, 8 negative)
- Throughput: **0.0385s** (**467.37 files/s**)
- Exact rule hits: **10 / 10**
- All findings (including low-confidence placeholders): `TP=10, FP=1, FN=0, TN=7` — Precision **0.9091**, Recall **1.0000**, F1 **0.9524** (`neg/placeholder.env` intentionally retained at low confidence instead of silently dropped)
- Actionable findings (Medium/High confidence): `TP=10, FP=0, FN=0, TN=8` — Precision **1.0000**, Recall **1.0000**, F1 **1.0000**

**Honest limitation:** This is a small synthetic smoke benchmark intended to catch regressions across rules and detectors. Real-world repositories contain noisier fixtures, obfuscated formats, and higher false-positive rates than a synthetic corpus.

## Self-Scan Check

    .\.venv\Scripts\sentinel.exe scan apps --fail-on high
    .\.venv\Scripts\sentinel.exe scan packages --fail-on high

Verified result: `apps` **32/32 files, 0 findings (exit 0)**; `packages` **19/19 files, 0 findings (exit 0)**. Scanning the full root flags the regex definitions inside `rules/providers/private_keys.yaml` and synthetic test/benchmark strings, which is why CI scans `apps` and `packages` directly.
