"""Secret redaction, keyed HMAC fingerprinting, and safe logging helpers."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
from pathlib import Path
import secrets
import threading


_HMAC_DOMAIN_PREFIX = b"sentinel:v1:"
_DEFAULT_KEY_FILENAME = "fingerprint.key"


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


class FingerprintKeyManager:
    """Manages local 256-bit HMAC keys for privacy-preserving correlation."""

    def __init__(self, key_bytes: bytes) -> None:
        if len(key_bytes) < 16:
            raise ValueError("Fingerprint key must be at least 16 bytes.")
        self._key = key_bytes

    @property
    def key_bytes(self) -> bytes:
        return self._key

    @classmethod
    def ephemeral(cls) -> FingerprintKeyManager:
        """Create a process-local key that is never persisted to disk."""
        return cls(secrets.token_bytes(32))

    @classmethod
    def load_or_create(cls, state_dir: Path | None = None) -> FingerprintKeyManager:
        """Load an existing local key or atomically create a new 256-bit key."""
        base_dir = state_dir or (Path.cwd() / ".sentinel")
        key_path = base_dir / _DEFAULT_KEY_FILENAME

        if key_path.exists():
            raw = key_path.read_bytes().strip()
            try:
                decoded = bytes.fromhex(raw.decode("ascii"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise RuntimeError(
                    f"Existing fingerprint key at {key_path} is corrupted."
                ) from exc
            return cls(decoded)

        base_dir.mkdir(parents=True, exist_ok=True)
        new_key = secrets.token_bytes(32)
        tmp_path = base_dir / f".{_DEFAULT_KEY_FILENAME}.tmp.{os.getpid()}"
        tmp_path.write_bytes(new_key.hex().encode("ascii"))
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            # Windows ACLs handle user-scoped permissions differently.
            pass
        os.replace(tmp_path, key_path)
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
