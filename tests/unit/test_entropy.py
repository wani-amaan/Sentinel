"""Unit tests for Shannon entropy calculation and character-set classification."""

from __future__ import annotations

import math

from sentinel_detectors.entropy import (
    CharsetType,
    EntropyConfig,
    analyze_entropy,
    char_frequencies,
    classify_charset,
    shannon_entropy,
)


def test_shannon_entropy_exact_values() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert math.isclose(shannon_entropy("ab"), 1.0, rel_tol=1e-9)
    assert math.isclose(shannon_entropy("abcd"), 2.0, rel_tol=1e-9)
    assert math.isclose(shannon_entropy("0123456789abcdef"), 4.0, rel_tol=1e-9)


def test_char_frequencies() -> None:
    assert char_frequencies("aabbca") == {"a": 3, "b": 2, "c": 1}


def test_classify_charset() -> None:
    assert classify_charset("") == CharsetType.EMPTY
    assert classify_charset("aaaaabbbbb") == CharsetType.LOW_DIVERSITY
    assert classify_charset("0123456789123456") == CharsetType.NUMERIC
    assert classify_charset("0123456789abcdef") == CharsetType.HEX
    assert classify_charset("AbCdEf0123456789") == CharsetType.ALPHANUMERIC
    assert classify_charset("AbCd+/==01234567") == CharsetType.BASE64
    assert classify_charset("AbCd-_==01234567") == CharsetType.BASE64URL
    assert classify_charset("p@ss!word#1234$%") == CharsetType.PRINTABLE_SYMBOL


def test_analyze_entropy_short_sample_warning_and_min_length() -> None:
    too_short = analyze_entropy("aB3$xY9!mN")
    assert too_short.exceeds_threshold is False
    assert too_short.is_short_sample is True
    assert "shorter than the minimum length" in too_short.explanation

    borderline = analyze_entropy("aB3dE5fG7hJ9kL2mN")
    assert borderline.is_short_sample is True
    assert "Short sample warning" in borderline.explanation


def test_analyze_entropy_hex_high_vs_repetitive() -> None:
    high_hex = analyze_entropy("4f8a9c1e7b2d6f0a3c5e8b1d9f2a4c6e")
    low_hex = analyze_entropy("00001111000011110000111100001111")

    assert high_hex.charset == CharsetType.HEX
    assert high_hex.exceeds_threshold is True
    assert "not standalone proof" in high_hex.explanation
    assert low_hex.exceeds_threshold is False


def test_analyze_entropy_respects_custom_config() -> None:
    strict = EntropyConfig(min_length=8, hex_threshold=3.5)
    result = analyze_entropy("0123456789abcdef", config=strict)
    assert result.threshold_used == 3.5
    assert result.exceeds_threshold is True
    assert result.to_dict()["charset"] == "hex"
