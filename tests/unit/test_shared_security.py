"""Unit tests for core models, redaction, keyed HMAC fingerprinting, and log scrubbing."""

from __future__ import annotations

import hashlib
import logging

import pytest

from sentinel_shared import (
    ConfidenceLevel,
    DetectionMethod,
    DetectionSignal,
    Finding,
    FindingStatus,
    FingerprintKeyManager,
    Location,
    SecretRedactionFilter,
    Severity,
    VerificationStatus,
    compute_hmac_fingerprint,
    fingerprints_equal,
    redact_line,
    redact_secret,
    stable_finding_id,
)


def test_redact_secret_empty_and_short() -> None:
    assert redact_secret("") == ""
    assert redact_secret("abc") == "****"
    assert redact_secret("123456") == "******"


def test_redact_secret_medium_and_long() -> None:
    med = redact_secret("abcdefghij")
    assert med.startswith("ab")
    assert "cdefghij" not in med
    assert "redacted:8 chars" in med

    long_val = "EXMP_9f8a7b6c5d4e3f2a1b0c9d8e7f6a"
    masked = redact_secret(long_val)
    assert long_val not in masked
    assert "redacted:" in masked
    assert masked.startswith("EXM")
    assert masked.endswith("6a")


def test_redact_secret_multiline_block() -> None:
    pem = "-----BEGIN FAKE KEY-----\nABCDEFGH12345678\n-----END FAKE KEY-----"
    masked = redact_secret(pem)
    assert "ABCDEFGH12345678" not in masked
    assert "multiline" in masked


def test_redact_line_scrubs_occurrences() -> None:
    secret = "tok_synthetic_9876543210"
    line = f'TOKEN = "{secret}"  # copy: {secret}'
    cleaned = redact_line(line, secret)
    assert secret not in cleaned
    assert cleaned.count("redacted:") == 2


def test_hmac_fingerprint_uses_key_and_domain_separation() -> None:
    val = "synthetic_credential_value_123"
    key_a = b"a" * 32
    key_b = b"b" * 32

    fp_a1 = compute_hmac_fingerprint(val, key_a, context="rule.alpha")
    fp_a2 = compute_hmac_fingerprint(val, key_a, context="rule.alpha")
    fp_b = compute_hmac_fingerprint(val, key_b, context="rule.alpha")
    fp_ctx = compute_hmac_fingerprint(val, key_a, context="rule.beta")
    unsalted = hashlib.sha256(val.encode("utf-8")).hexdigest()

    assert fp_a1.startswith("hmac-sha256:")
    assert fingerprints_equal(fp_a1, fp_a2)
    assert not fingerprints_equal(fp_a1, fp_b)
    assert not fingerprints_equal(fp_a1, fp_ctx)
    assert unsalted not in fp_a1


def test_hmac_fingerprint_rejects_empty_key() -> None:
    with pytest.raises(ValueError):
        compute_hmac_fingerprint("value", b"")


def test_key_manager_persists_and_reloads(tmp_path) -> None:
    mgr1 = FingerprintKeyManager.load_or_create(tmp_path)
    mgr2 = FingerprintKeyManager.load_or_create(tmp_path)
    assert mgr1.fingerprint("sample") == mgr2.fingerprint("sample")


def test_secret_redaction_filter_scrubs_log_records() -> None:
    flt = SecretRedactionFilter()
    secret = "synthetic_secret_for_logging_test"
    flt.register(secret)

    record = logging.LogRecord(
        name="sentinel",
        level=logging.WARNING,
        pathname="test.py",
        lineno=1,
        msg="Found candidate %s in config",
        args=(secret,),
        exc_info=None,
    )
    assert flt.filter(record) is True
    assert secret not in record.getMessage()
    assert "redacted:" in record.getMessage()


def test_finding_serialization_distinguishes_severity_and_confidence() -> None:
    raw_secret = "SYNTHETIC_API_KEY_VALUE_DO_NOT_LEAK"
    key_mgr = FingerprintKeyManager.ephemeral()
    fp = key_mgr.fingerprint(raw_secret, context="test.rule")
    fid = stable_finding_id(fp, "test.rule", "src\\app.py", 12)

    finding = Finding(
        finding_id=fid,
        fingerprint=fp,
        rule_id="test.rule",
        title="Synthetic API credential",
        provider="test",
        category="api_key",
        severity=Severity.HIGH,
        confidence=ConfidenceLevel.MEDIUM,
        confidence_score=0.62,
        redacted_value=redact_secret(raw_secret),
        location=Location(
            file_path="src\\app.py",
            line_number=12,
            column_start=10,
            column_end=45,
            variable_name="API_KEY",
            context_snippet=redact_line(f'API_KEY = "{raw_secret}"', raw_secret),
        ),
        signals=(
            DetectionSignal(
                method=DetectionMethod.SIGNATURE,
                signal_id="sig.test",
                label="Recognized format",
                detail="Matched synthetic test rule.",
                weight=0.5,
            ),
        ),
        explanation="Synthetic unit test finding.",
        remediation="Rotate if real.",
    )

    payload = finding.to_dict()
    assert fid.startswith("SNT-")
    assert raw_secret not in str(payload)
    assert payload["severity"] == "high"
    assert payload["confidence"] == "medium"
    assert payload["status"] == FindingStatus.NEEDS_INVESTIGATION.value
    assert payload["verification_status"] == VerificationStatus.UNVERIFIED.value
    assert payload["location"]["file_path"] == "src/app.py"
