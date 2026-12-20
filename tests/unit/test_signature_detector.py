"""Unit tests for modular YAML rules and the signature detector.

All test tokens are synthetic and assembled at runtime so the test suite never
contains literal provider-formatted credentials.
"""

from __future__ import annotations

from sentinel_detectors.rules import RuleRegistry, SignatureDetector


def _load_detector() -> tuple[RuleRegistry, SignatureDetector]:
    registry = RuleRegistry.load_from_directory()
    return registry, SignatureDetector(registry)


def test_rule_registry_loads_all_modular_rules() -> None:
    registry, _ = _load_detector()
    rule_ids = {r.rule_id for r in registry.rules}

    assert "aws.access_key_id" in rule_ids
    assert "aws.secret_access_key" in rule_ids
    assert "github.personal_access_token" in rule_ids
    assert "google.api_key" in rule_ids
    assert "slack.api_token" in rule_ids
    assert "stripe.live_secret_key" in rule_ids
    assert "crypto.openssh_private_key" in rule_ids
    assert "generic.database_connection_url" in rule_ids
    assert "generic.jwt_token" in rule_ids
    assert len(registry.list_rules(provider="aws")) == 2
    assert ".git" in registry.exclusions.excluded_dirs


def test_detects_synthetic_provider_tokens() -> None:
    _, detector = _load_detector()
    aws_id = "AK" + "IA" + "IOSFODNN7EXAMPLE"
    gh_pat = "gh" + "p_" + ("A1b2C3d4E5f6" * 3)
    google_key = "AI" + "za" + ("AbCdEfGhIjKlMnOpQrStUvWxYz012345678")
    slack_tok = "xo" + "xb-" + "123456789012-1234567890123-abcDEFghiJKLmnoPQR"
    stripe_live = "sk_" + "live_" + ("9z8Y7x6W5v4U3t2S1r0Q9p8O")

    sample = "\n".join(
        [
            f'AWS_ID = "{aws_id}"',
            f'GH = "{gh_pat}"',
            f'GKEY = "{google_key}"',
            f'SLACK = "{slack_tok}"',
            f'STRIPE = "{stripe_live}"',
        ]
    )
    matched_ids = {m.rule.rule_id for m in detector.detect_in_text(sample)}

    assert "aws.access_key_id" in matched_ids
    assert "github.personal_access_token" in matched_ids
    assert "google.api_key" in matched_ids
    assert "slack.api_token" in matched_ids
    assert "stripe.live_secret_key" in matched_ids


def test_detects_multiline_private_key_block() -> None:
    _, detector = _load_detector()
    header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    footer = "-----END " + "OPENSSH PRIVATE KEY-----"
    content = f"{header}\nSYNTHETICKEYBODYDATA1234567890\n{footer}\n"

    matches = detector.detect_in_text(content)
    ids = {m.rule.rule_id for m in matches}
    assert "crypto.openssh_private_key" in ids
    assert matches[0].line_number == 1


def test_detects_database_url_and_flags_placeholder_without_dropping() -> None:
    _, detector = _load_detector()
    db_url = "postgres://" + "admin:example_placeholder_pw" + "@localhost:5432/app"
    matches = detector.detect_in_text(f'DATABASE_URL="{db_url}"')
    db_matches = [m for m in matches if m.rule.rule_id == "generic.database_connection_url"]

    assert len(db_matches) == 1
    assert db_matches[0].raw_value == "example_placeholder_pw"
    assert db_matches[0].is_placeholder_like is True


def test_low_entropy_generic_secret_is_flagged_not_silently_dropped() -> None:
    _, detector = _load_detector()
    line = 'PASSWORD = "aaaaaaaaaaaa"'
    matches = [m for m in detector.detect_in_text(line) if m.rule.rule_id == "generic.secret_assignment"]

    assert len(matches) == 1
    assert matches[0].below_min_entropy is True
    assert matches[0].is_placeholder_like is True


def test_clean_code_produces_no_signature_matches() -> None:
    _, detector = _load_detector()
    clean = "def greet(name: str) -> str:\n    return f'Hello, {name}'\n"
    assert detector.detect_in_text(clean) == []
