# Security Policy & Model

## Local-First Guarantee

SENTINEL processes repositories locally. It does not transmit source code, Git history, or candidate credentials to external services during offline scanning.

## Secret Handling Principles

- **Redaction by default**: Terminal output, logs, reports, and API responses redact candidate secret values.
- **Keyed HMAC fingerprinting**: Finding correlation and false-positive tracking use HMAC-SHA256 keyed with a locally stored secret key (never bare unsalted hashes for low-entropy secrets).
- **No shell interpolation**: Git analysis runs via argument arrays without invoking a shell.
- **No untrusted execution**: SENTINEL never executes code from scanned repositories.
- **Distinguish removal from revocation**: Removing a credential from the working tree does not invalidate it or erase it from Git history.

## Known Limitations (Current Phase)

- Initial scaffold phase; detection engine, Git forensics, CLI/TUI, API, and web console are being implemented incrementally.
- Static pattern and entropy analysis cannot prove whether a credential is currently active or determine its cloud permissions.

## Reporting Vulnerabilities

If you discover a security issue in SENTINEL, avoid committing real credentials to issue trackers. Open a private report to the repository maintainer with minimal redacted reproduction steps.

## Security Hardening (Phases 6-7)

- **HMAC key protection:** `.sentinel/fingerprint.key` redacts key bytes from `__repr__`/`__str__`, writes atomically (`0o600` POSIX + best-effort Windows `icacls` user-only `(R,W)` with `shell=False`), rejects corrupt/empty/directory/symlink paths, and refuses to silently regenerate a key when `baseline.json` contains entries.
- **Strict baseline validation:** Empty, corrupt, or invalid-schema `baseline.json` files raise `BaselineLoadError` instead of being silently overwritten.
- **Report export safety:** `sanitize_report_basename()` blocks path traversal (`..`, `/`, `\`), invalid characters, and Windows reserved device names (`CON`, `NUL`, `COM1-9`, `LPT1-9`).
- **Safe Git execution:** All Git calls use `shell=False` and NUL-delimited parsing (`-z`) for staged index scanning.
- **Offline revocation honesty:** Removing a secret from current files never revokes it; offline scans always report revocation status as `UNVERIFIED`.
