"""Secret redaction, keyed HMAC fingerprinting, and safe logging helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import subprocess
from pathlib import Path
import secrets
import threading


_HMAC_DOMAIN_PREFIX = b"sentinel:v1:"
_DEFAULT_KEY_FILENAME = "fingerprint.key"
_DEFAULT_BASELINE_FILENAME = "baseline.json"


class FingerprintKeyError(RuntimeError):
    """Raised when a local HMAC fingerprint key is missing, corrupt, or unsafe."""


def redact_secret(value: str, visible_prefix: int = 3, visible_suffix: int = 2) -> str:
    """Redact a candidate credential value without exposing usable secret material."""
    if not value:
        return ""

    if "\n" in value or "-----BEGIN " in value:
        return f"[redacted multiline value: {len(value)} chars]"

    length = len(value)
    if length <= 6:
        return "*" * max(length, 4)

    if length <= 12:
        prefix_len = min(2, max(1, visible_prefix))
        return f"{value[:prefix_len]}[redacted:{length - prefix_len} chars]"

    prefix_len = min(4, max(0, visible_prefix))
    suffix_len = min(2, max(0, visible_suffix))
    # Never expose more than ~35% of the value.
    while prefix_len + suffix_len > max(2, int(length * 0.35)):
        if suffix_len > 0:
            suffix_len -= 1
        elif prefix_len > 1:
            prefix_len -= 1
        else:
            break

    hidden_count = length - prefix_len - suffix_len
    prefix = value[:prefix_len]
    suffix = value[-suffix_len:] if suffix_len > 0 else ""
    return f"{prefix}[redacted:{hidden_count} chars]{suffix}"


def redact_line(line: str, secret_value: str) -> str:
    """Replace all occurrences of a candidate secret value in a line snippet."""
    if not line or not secret_value:
        return line

    redacted = redact_secret(secret_value)
    cleaned = line.replace(secret_value, redacted)

    if "\n" in secret_value:
        for segment in secret_value.splitlines():
            stripped = segment.strip()
            if len(stripped) >= 8 and not stripped.startswith("-----"):
                cleaned = cleaned.replace(stripped, "[redacted]")

    return cleaned


def compute_hmac_fingerprint(secret_value: str, key: bytes, context: str = "") -> str:
    """Compute a domain-separated keyed HMAC-SHA256 fingerprint.

    Using a locally stored random key prevents offline dictionary guessing
    against low-entropy candidate values compared to unsalted hashes.
    """
    if not key:
        raise ValueError("HMAC fingerprinting requires a non-empty key.")

    mac = hmac.new(key, _HMAC_DOMAIN_PREFIX, hashlib.sha256)
    if context:
        mac.update(context.encode("utf-8"))
        mac.update(b"\x00")
    mac.update(secret_value.encode("utf-8"))
    return f"hmac-sha256:{mac.hexdigest()}"


def fingerprints_equal(first: str, second: str) -> bool:
    """Constant-time comparison for stored finding fingerprints."""
    return hmac.compare_digest(first.encode("utf-8"), second.encode("utf-8"))


def find_repo_state_dir(target_path: Path) -> Path:
    """Resolve the .sentinel state directory for a target path.

    When target_path sits inside a Git repository, reuses the repository root's
    .sentinel directory instead of scattering nested state directories.
    """
    resolved = target_path.resolve()
    start_dir = resolved if resolved.is_dir() else resolved.parent

    for candidate in (start_dir, *start_dir.parents):
        if (candidate / ".git").exists():
            return candidate / ".sentinel"
        if (candidate / ".sentinel").is_dir() and candidate == start_dir:
            return candidate / ".sentinel"

    return start_dir / ".sentinel"


def _baseline_has_entries(baseline_path: Path) -> bool:
    """Return True if an existing baseline file contains (or may contain) entries.

    Conservatively returns True when an existing baseline file cannot be parsed
    so we never silently regenerate a key and orphan saved fingerprints.
    """
    if not baseline_path.exists() and not baseline_path.is_symlink():
        return False
    try:
        raw = baseline_path.read_text(encoding="utf-8").strip()
    except OSError:
        return True
    if not raw:
        return False
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return True
    if isinstance(data, list):
        return len(data) > 0
    if isinstance(data, dict):
        for key in ("entries", "records", "suppressions", "decisions", "findings"):
            if key in data:
                section = data[key]
                if isinstance(section, (dict, list)):
                    return len(section) > 0
                return bool(section)
        non_meta = {k: v for k, v in data.items() if k not in {"version", "schema_version"}}
        return any(bool(v) for v in non_meta.values())
    return True


def _read_key_file(key_path: Path) -> bytes:
    """Read and validate an existing hex-encoded HMAC key file."""
    if key_path.is_dir():
        raise FingerprintKeyError(
            f"Fingerprint key path '{key_path}' is a directory, not a key file."
        )
    try:
        raw = key_path.read_bytes().strip()
    except OSError as exc:
        raise FingerprintKeyError(
            f"Unable to read fingerprint key at '{key_path}': {exc}"
        ) from exc

    if not raw:
        raise FingerprintKeyError(
            f"Existing fingerprint key at '{key_path}' is empty. "
            "Restore it from backup before scanning or triaging existing baselines."
        )
    try:
        decoded = bytes.fromhex(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise FingerprintKeyError(
            f"Existing fingerprint key at '{key_path}' is corrupted. "
            "Restore it from backup; SENTINEL will not silently overwrite it."
        ) from exc

    if len(decoded) < 16:
        raise FingerprintKeyError(
            f"Existing fingerprint key at '{key_path}' is too short ({len(decoded)} bytes); "
            "at least 16 bytes are required."
        )
    return decoded


def _write_key_file_atomic(key_path: Path, key_bytes: bytes) -> None:
    """Atomically write a new HMAC key with restrictive POSIX permissions."""
    base_dir = key_path.parent
    base_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = base_dir / f".{_DEFAULT_KEY_FILENAME}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    payload = key_bytes.hex().encode("ascii")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            # Windows ACLs govern user-scoped permissions outside POSIX mode bits.
            pass
        os.replace(tmp_path, key_path)
        _restrict_key_file_permissions(key_path)
    except OSError as exc:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise FingerprintKeyError(
            f"Unable to securely persist fingerprint key at '{key_path}': {exc}"
        ) from exc


def _restrict_key_file_permissions(key_path: Path) -> None:
    """Restrict fingerprint key permissions to the current user (best-effort)."""
    if os.name == "nt":
        user = os.environ.get("USERNAME", "").strip()
        domain = os.environ.get("USERDOMAIN", "").strip()
        if not user:
            return
        principal = f"{domain}\\{user}" if domain else user
        try:
            subprocess.run(
                [
                    "icacls",
                    str(key_path),
                    "/inheritance:r",
                    "/grant:r",
                    f"{principal}:(R,W)",
                ],
                shell=False,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return
    else:
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            return


class FingerprintKeyManager:
    """Manages local 256-bit HMAC keys for privacy-preserving correlation."""

    def __init__(self, key_bytes: bytes) -> None:
        if len(key_bytes) < 16:
            raise ValueError("Fingerprint key must be at least 16 bytes.")
        self._key = key_bytes

    def __repr__(self) -> str:
        return f"FingerprintKeyManager(<redacted {len(self._key) * 8}-bit key>)"

    def __str__(self) -> str:
        return self.__repr__()

    @property
    def key_bytes(self) -> bytes:
        return self._key

    @classmethod
    def ephemeral(cls) -> FingerprintKeyManager:
        """Create a process-local key that is never persisted to disk."""
        return cls(secrets.token_bytes(32))

    @classmethod
    def load_existing(cls, state_dir: Path | None = None) -> FingerprintKeyManager:
        """Load an existing persisted key without ever generating a new one."""
        base_dir = state_dir or (Path.cwd() / ".sentinel")
        key_path = base_dir / _DEFAULT_KEY_FILENAME
        if not key_path.exists() and not key_path.is_symlink():
            raise FingerprintKeyError(
                f"No fingerprint key found at '{key_path}'."
            )
        return cls(_read_key_file(key_path))

    @classmethod
    def load_or_create(
        cls,
        state_dir: Path | None = None,
        *,
        baseline_path: Path | None = None,
        allow_create: bool = True,
    ) -> FingerprintKeyManager:
        """Load an existing local key or atomically create a new 256-bit key.

        Refuses to silently create a new key if an existing baseline file already
        contains entries whose HMAC fingerprints would be invalidated.
        """
        base_dir = state_dir or (Path.cwd() / ".sentinel")
        key_path = base_dir / _DEFAULT_KEY_FILENAME

        if key_path.exists() or key_path.is_symlink():
            return cls(_read_key_file(key_path))

        effective_baseline = baseline_path or (base_dir / _DEFAULT_BASELINE_FILENAME)
        if _baseline_has_entries(effective_baseline):
            raise FingerprintKeyError(
                f"Fingerprint key '{key_path}' is missing, but baseline file "
                f"'{effective_baseline}' already exists with entries. Refusing to "
                "silently generate a new key because that would invalidate existing "
                "baseline fingerprints. Restore the original fingerprint.key or move "
                "the stale baseline aside explicitly."
            )

        if not allow_create:
            raise FingerprintKeyError(
                f"Fingerprint key '{key_path}' does not exist and key creation is disabled."
            )

        new_key = secrets.token_bytes(32)
        _write_key_file_atomic(key_path, new_key)
        return cls(new_key)

    def fingerprint(self, secret_value: str, context: str = "") -> str:
        return compute_hmac_fingerprint(secret_value, self._key, context=context)


class SecretRedactionFilter(logging.Filter):
    """Logging filter that scrubs registered raw secret values from log output."""

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self._values: set[str] = set()

    def register(self, value: str) -> None:
        """Register a sensitive value to scrub from subsequent log records."""
        if value and len(value) >= 6:
            with self._lock:
                self._values.add(value)

    def clear(self) -> None:
        with self._lock:
            self._values.clear()

    def _scrub(self, text: str) -> str:
        with self._lock:
            candidates = sorted(self._values, key=len, reverse=True)
        result = text
        for secret in candidates:
            if secret in result:
                result = result.replace(secret, redact_secret(secret))
        return result

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = self._scrub(rendered)
        record.args = ()
        return True
