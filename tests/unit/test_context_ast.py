"""Unit tests for context analysis and Python AST analysis."""

from __future__ import annotations

from sentinel_detectors.context import analyze_context
from sentinel_detectors.python_ast import analyze_python_source
from sentinel_detectors.rules import RuleRegistry


def test_context_boosts_production_and_lowers_placeholder_without_suppressing() -> None:
    exclusions = RuleRegistry.load_from_directory().exclusions

    prod_ctx = analyze_context(
        "deploy/production.env",
        'API_KEY = "9f8e7d6c5b4a3f2e1d0c9b8a"',
        "9f8e7d6c5b4a3f2e1d0c9b8a",
        exclusions,
    )
    assert prod_ctx.has_suspicious_name is True
    assert prod_ctx.is_production_path is True
    assert prod_ctx.confidence_delta > 0

    example_ctx = analyze_context(
        "docs/examples.md",
        'EXAMPLE_API_KEY = "placeholder_secret_12345"',
        "placeholder_secret_12345",
        exclusions,
    )
    assert example_ctx.has_benign_qualifier is True
    assert example_ctx.is_test_or_doc_path is True
    assert example_ctx.is_placeholder_value is True
    assert example_ctx.confidence_delta < 0


def test_python_ast_detects_nested_dict_kwargs_and_concatenation() -> None:
    part_a = "Z9x8C7v6B5n4"
    part_b = "M3k2J1h0G9f8"
    source = "\n".join(
        [
            "import os",
            "SAFE_KEY = os.getenv('API_KEY')",
            f'SPLIT_TOKEN = "{part_a}" + "{part_b}"',
            'CONFIG = {"auth": {"client_secret": "Q1w2E3r4T5y6U7i8O9p0A1s2"}}',
            'connect(api_key="L9k8J7h6G5f4D3s2A1p0O9i8")',
        ]
    )
    result = analyze_python_source(source)
    assert result.parse_error is None
    assert 2 in result.env_lookup_lines

    names = {c.variable_name for c in result.candidates}
    assert "SAFE_KEY" not in names
    assert "SPLIT_TOKEN" in names
    assert any(n.endswith("client_secret") for n in names)
    assert "api_key" in names

    split_cand = next(c for c in result.candidates if c.variable_name == "SPLIT_TOKEN")
    assert split_cand.is_concatenated is True
    assert split_cand.raw_value == part_a + part_b


def test_python_ast_handles_syntax_errors_gracefully() -> None:
    result = analyze_python_source("def broken(:\n    pass")
    assert result.candidates == ()
    assert result.parse_error is not None
