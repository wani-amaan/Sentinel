"""Synthetic benchmark measuring SENTINEL precision, recall, F1, and throughput.

All credential-like samples are assembled dynamically inside a temporary directory
so no raw tokens are committed to the repository.
"""

from __future__ import annotations

import argparse
import json
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from sentinel_engine.scanner import SentinelScanner
from sentinel_shared.models import ConfidenceLevel


@dataclass(frozen=True)
class BenchmarkCase:
    rel_path: str
    content: str
    expected_secret: bool
    expected_rule: str | None = None


def build_synthetic_corpus() -> list[BenchmarkCase]:
    aws_key = "AK" + "IA" + "Q7M2X9K4P8R3T5V6"
    gh_pat = "gh" + "p_" + "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4"
    gh_fg = (
        "github_" + "pat_" + "11ABCDEFG0"
        + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4"
    )
    google_key = "AI" + "za" + "Sy" + "D9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9f"
    slack_tok = "xo" + "xb-" + "123456789012-" + "1234567890123-" + "aBcDeFgHiJkLmNoPqRsTuVwX"
    stripe_live = "sk_" + "live_" + "51H8x9K2mN4pQ6rS8tU0vW2x"
    db_url = "post" + "gres://appuser:" + "Sup3rS3cretDBp4ss!" + "@db.internal:5432/prod"
    jwt_tok = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        + ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlNlbnRpbmVsVGVzdCJ9"
        + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    generic_secret = "v9K2mP7qR4tW8xY3zB6nM1cD5fG0hJ2k"
    rsa_header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    rsa_footer = "-----END " + "RSA PRIVATE KEY-----"
    rsa_body = (
        "MIIEowIBAAKCAQEA7V5rM2xQ9kL4nP8tW1yZ3bC6dE9fG2hJ5kM8pQ1rS4tU7vW0x\n"
        "Y3zA6bC9dE2fG5hJ8kL1mN4pQ7rS0tU3vW6xY9zA2bC5dE8fG1hJ4kL7mN0pQ3rS\n"
    )

    return [
        # Positives (10)
        BenchmarkCase("pos/aws.env", f"AWS_ACCESS_KEY_ID={aws_key}\n", True, "aws.access_key_id"),
        BenchmarkCase("pos/github.py", f'TOKEN = "{gh_pat}"\n', True, "github.personal_access_token"),
        BenchmarkCase("pos/github_fg.yml", f"token: {gh_fg}\n", True, "github.fine_grained_pat"),
        BenchmarkCase("pos/google.js", f'const key = "{google_key}";\n', True, "google.api_key"),
        BenchmarkCase("pos/slack.env", f"SLACK_TOKEN={slack_tok}\n", True, "slack.api_token"),
        BenchmarkCase("pos/stripe.py", f'STRIPE_KEY = "{stripe_live}"\n', True, "stripe.live_secret_key"),
        BenchmarkCase("pos/database.env", f"DATABASE_URL={db_url}\n", True, "generic.database_connection_url"),
        BenchmarkCase("pos/jwt.txt", f"auth_header: {jwt_tok}\n", True, "generic.jwt_token"),
        BenchmarkCase("pos/generic.py", f'PROD_API_KEY = "{generic_secret}"\n', True, "generic.secret_assignment"),
        BenchmarkCase("pos/id_rsa.pem", f"{rsa_header}\n{rsa_body}{rsa_footer}\n", True, "crypto.rsa_private_key"),
        # Negatives / realistic distractors (8)
        BenchmarkCase(
            "neg/clean_module.py",
            "from dataclasses import dataclass\n\n@dataclass\nclass Item:\n    name: str\n    count: int = 0\n",
            False,
        ),
        BenchmarkCase(
            "neg/env_lookup.py",
            'import os\nAPI_KEY = os.environ.get("API_KEY")\nDB = os.getenv("DATABASE_URL", "")\n',
            False,
        ),
        BenchmarkCase(
            "neg/uuid_config.json",
            '{"request_id": "550e8400-e29b-41d4-a716-446655440000", "env": "production"}\n',
            False,
        ),
        BenchmarkCase(
            "neg/git_sha.txt",
            "commit_sha=d41d8cd98f00b204e9800998ecf8427e\n",
            False,
        ),
        BenchmarkCase(
            "neg/app_settings.yml",
            "service:\n  host: 127.0.0.1\n  port: 8080\n  debug: false\n",
            False,
        ),
        BenchmarkCase(
            "neg/readme.md",
            "# Service Notes\nStore runtime credentials in a dedicated secret manager or local environment.\n",
            False,
        ),
        BenchmarkCase(
            "neg/placeholder.env",
            'API_KEY="YOUR_API_KEY_HERE"\nSECRET_KEY="changeme"\n',
            False,
        ),
        BenchmarkCase(
            "neg/example_bool.py",
            "ENABLE_METRICS = True\nMAX_RETRIES = 3\nTIMEOUT_SECONDS = 30\n",
            False,
        ),
    ]


def _score(cases: list[BenchmarkCase], alerted: set[str]) -> dict[str, float | int]:
    tp = sum(1 for c in cases if c.expected_secret and c.rel_path in alerted)
    fn = sum(1 for c in cases if c.expected_secret and c.rel_path not in alerted)
    fp = sum(1 for c in cases if not c.expected_secret and c.rel_path in alerted)
    tn = sum(1 for c in cases if not c.expected_secret and c.rel_path not in alerted)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def run_benchmark() -> dict[str, object]:
    cases = build_synthetic_corpus()
    scanner = SentinelScanner()

    with tempfile.TemporaryDirectory(prefix="sentinel-bench-") as tmp:
        root = Path(tmp)
        for case in cases:
            dest = root / case.rel_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(case.content, encoding="utf-8", newline="\n")

        start = time.perf_counter()
        result = scanner.scan_path(root)
        elapsed = time.perf_counter() - start

    all_alerted = {f.location.file_path.replace("\\", "/") for f in result.findings}
    actionable_alerted = {
        f.location.file_path.replace("\\", "/")
        for f in result.findings
        if f.confidence in {ConfidenceLevel.HIGH, ConfidenceLevel.MEDIUM}
    }
    matched_expected_rules = sorted(
        {
            c.expected_rule
            for c in cases
            if c.expected_secret
            and c.expected_rule
            and any(
                f.location.file_path.replace("\\", "/") == c.rel_path
                and f.rule_id == c.expected_rule
                for f in result.findings
            )
        }
    )
    missed_expected_rules = sorted(
        {
            c.expected_rule
            for c in cases
            if c.expected_secret and c.expected_rule and c.expected_rule not in matched_expected_rules
        }
    )

    files_per_sec = round(result.summary.files_scanned / elapsed, 2) if elapsed > 0 else 0.0
    return {
        "corpus_size": len(cases),
        "positives": sum(1 for c in cases if c.expected_secret),
        "negatives": sum(1 for c in cases if not c.expected_secret),
        "files_scanned": result.summary.files_scanned,
        "findings_total": result.summary.findings_count,
        "elapsed_seconds": round(elapsed, 4),
        "files_per_second": files_per_sec,
        "all_findings_metrics": _score(cases, all_alerted),
        "actionable_metrics": _score(cases, actionable_alerted),
        "matched_expected_rules": matched_expected_rules,
        "missed_expected_rules": missed_expected_rules,
        "false_positive_files_all": sorted(
            c.rel_path for c in cases if not c.expected_secret and c.rel_path in all_alerted
        ),
        "false_positive_files_actionable": sorted(
            c.rel_path for c in cases if not c.expected_secret and c.rel_path in actionable_alerted
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SENTINEL synthetic accuracy benchmark.")
    parser.add_argument("--json", action="store_true", help="Print JSON output.")
    args = parser.parse_args()

    report = run_benchmark()
    if args.json:
        print(json.dumps(report, indent=2))
        return

    print("SENTINEL Synthetic Benchmark")
    print(f"  Corpus: {report['corpus_size']} files ({report['positives']} positive, {report['negatives']} negative)")
    print(f"  Scanned: {report['files_scanned']} files in {report['elapsed_seconds']}s ({report['files_per_second']} files/s)")
    print(f"  All findings     -> {report['all_findings_metrics']}")
    print(f"  Actionable (M/H) -> {report['actionable_metrics']}")
    print(f"  Exact rule hits  -> {len(report['matched_expected_rules'])}/{report['positives']}")
    if report["missed_expected_rules"]:
        print(f"  Missed rules     -> {report['missed_expected_rules']}")
    if report["false_positive_files_all"]:
        print(f"  Low-conf/FP (all)-> {report['false_positive_files_all']}")
    if report["false_positive_files_actionable"]:
        print(f"  FP (actionable)  -> {report['false_positive_files_actionable']}")


if __name__ == "__main__":
    main()
