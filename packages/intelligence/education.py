"""Built-in documentation, security concepts, and guided action helpers.

Shared across the CLI, interactive TUI, and API so first-time users learn
security terminology and workflows directly inside SENTINEL.
"""

from __future__ import annotations

from dataclasses import dataclass

from sentinel_shared.models import Finding, ScanResult, Severity


@dataclass(slots=True, frozen=True)
class DocTopic:
    """Single searchable educational concept or operational guide."""

    topic_id: str
    title: str
    category: str  # "concept" | "guide"
    summary: str
    body: str
    why_it_matters: str
    cli_examples: tuple[str, ...]
    related_topics: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "topic_id": self.topic_id,
            "title": self.title,
            "category": self.category,
            "summary": self.summary,
            "body": self.body,
            "why_it_matters": self.why_it_matters,
            "cli_examples": list(self.cli_examples),
            "related_topics": list(self.related_topics),
        }


@dataclass(slots=True, frozen=True)
class GuidedAction:
    """Safe, non-destructive recommended next step."""

    label: str
    reason: str
    command: str

    def to_dict(self) -> dict[str, str]:
        return {
            "label": self.label,
            "reason": self.reason,
            "command": self.command,
        }


DOC_TOPICS: tuple[DocTopic, ...] = (
    DocTopic(
        topic_id="shannon_entropy",
        title="Shannon Entropy",
        category="concept",
        summary="Measures character randomness in bits per character.",
        body=(
            "Shannon entropy uses H(X) = -sum(P(x) * log2(P(x))). "
            "Repetitive text like 'aaaa' has entropy 0.0, while random hex or "
            "Base64 tokens produce much higher values. Short strings under 20 "
            "characters fluctuate statistically, so SENTINEL flags them with a "
            "short-sample warning."
        ),
        why_it_matters=(
            "High entropy helps catch custom credentials that have no known "
            "provider prefix — but it is NEVER standalone proof of a secret "
            "because UUIDs, file hashes, and encoded assets are also random-looking."
        ),
        cli_examples=("sentinel scan .", "sentinel docs shannon_entropy"),
        related_topics=("credential_signatures", "false_positives", "detection_confidence"),
    ),
    DocTopic(
        topic_id="credential_signatures",
        title="Credential Signatures",
        category="concept",
        summary="Structured provider patterns such as AWS, GitHub, Slack, Stripe, and PEM keys.",
        body=(
            "SENTINEL loads modular YAML rules from rules/providers/ and "
            "rules/generic/. Each rule defines a focused regular expression, "
            "default severity, expected variable context, false-positive "
            "guidance, and remediation advice."
        ),
        why_it_matters=(
            "Matching a prefix suggests what type of credential might be present, "
            "yet a formatted prefix alone does not prove a key is live or active."
        ),
        cli_examples=("sentinel rules list", "sentinel docs credential_signatures"),
        related_topics=("detection_confidence", "security_severity"),
    ),
    DocTopic(
        topic_id="detection_confidence",
        title="Detection Confidence",
        category="concept",
        summary="How strongly combined evidence indicates a genuine credential.",
        body=(
            "Confidence (low, medium, high) combines independent signals: "
            "provider signature match, Shannon entropy, variable/path context, "
            "and Python AST literal resolution. It is a heuristic score, NOT "
            "a calibrated statistical probability."
        ),
        why_it_matters=(
            "Separating confidence from severity lets you triage high-confidence "
            "exposures first without hiding suspicious values found in tests or docs."
        ),
        cli_examples=("sentinel scan .", "sentinel docs security_severity"),
        related_topics=("security_severity", "false_positives"),
    ),
    DocTopic(
        topic_id="security_severity",
        title="Security Severity",
        category="concept",
        summary="Potential blast radius if an exposed credential turns out to be real.",
        body=(
            "Severity (critical, high, medium, low, informational) reflects the "
            "credential category and exposure context (for example, live payment "
            "keys or private keys vs sandbox test keys). SENTINEL never guesses "
            "cloud IAM permissions it has not verified."
        ),
        why_it_matters=(
            "A low-confidence finding can still be critical severity if it looks "
            "like a private key in production configuration."
        ),
        cli_examples=("sentinel scan . --format json", "sentinel docs secret_rotation"),
        related_topics=("detection_confidence", "secret_rotation"),
    ),
    DocTopic(
        topic_id="false_positives",
        title="False Positives",
        category="concept",
        summary="Benign values that resemble credentials (placeholders, mocks, hashes).",
        body=(
            "Variables named EXAMPLE_API_KEY or files under docs/ and tests/ "
            "lower confidence rather than silently disappearing. You can record "
            "a false positive with an explicit reason in a baseline file so "
            "future CI runs ignore it while keeping it inspectable."
        ),
        why_it_matters=(
            "Blindly ignoring 'test' or 'example' paths causes real leaked keys "
            "to be missed when developers copy production configs into tests."
        ),
        cli_examples=("sentinel baseline create", "sentinel docs repository_baselines"),
        related_topics=("repository_baselines", "detection_confidence"),
    ),
    DocTopic(
        topic_id="git_historical_exposure",
        title="Git Historical Exposure",
        category="concept",
        summary="Deleted secrets remain readable inside past Git commits.",
        body=(
            "Git preserves snapshots across commits, branches, and tags. Even "
            "when a developer deletes a credential in a follow-up commit, anyone "
            "with repository access can still retrieve it from history."
        ),
        why_it_matters=(
            "Removing a file line is NOT the same as revoking a credential. "
            "Always rotate the credential with the provider first."
        ),
        cli_examples=("sentinel scan . --history", "sentinel docs secret_rotation"),
        related_topics=("secret_rotation", "scanning"),
    ),
    DocTopic(
        topic_id="secret_rotation",
        title="Secret Rotation",
        category="concept",
        summary="Safe order of operations when a real credential is exposed.",
        body=(
            "1. Revoke or rotate the credential in the provider dashboard first.\n"
            "2. Check provider audit logs for unexpected usage.\n"
            "3. Replace hardcoded values with environment variables or a secret store.\n"
            "4. Remove the exposure from code and, if policy requires, coordinate a "
            "safe Git history rewrite with your team."
        ),
        why_it_matters=(
            "Rewriting Git history without rotating leaves the exposed secret "
            "valid for anyone who already cloned or fetched the commit."
        ),
        cli_examples=("sentinel docs git_historical_exposure",),
        related_topics=("git_historical_exposure", "security_severity"),
    ),
    DocTopic(
        topic_id="repository_baselines",
        title="Repository Baselines",
        category="concept",
        summary="Reviewed snapshot of acknowledged findings stored by keyed HMAC fingerprint.",
        body=(
            "A baseline records finding fingerprints, rule IDs, file paths, "
            "review status, and mandatory written reasons — never raw secret "
            "values. CI checks can fail only on newly introduced findings."
        ),
        why_it_matters=(
            "Teams can adopt secret scanning immediately on older repositories "
            "without blocking every pull request on previously reviewed items."
        ),
        cli_examples=("sentinel baseline create", "sentinel scan . --baseline .sentinel/baseline.json"),
        related_topics=("false_positives", "integrations"),
    ),
    DocTopic(
        topic_id="installation",
        title="Installation & Environment",
        category="guide",
        summary="Install core engine, CLI, TUI, or API extras cleanly.",
        body=(
            "Use a Python 3.11+ virtual environment:\n"
            "  python -m venv .venv\n"
            "  .\\.venv\\Scripts\\Activate.ps1\n"
            "  pip install -e \".[cli,tui,dev]\"\n"
            "Run 'sentinel doctor' to verify Python, Git, and rule loading."
        ),
        why_it_matters="Keeps core scanning lightweight and local-first.",
        cli_examples=("sentinel doctor",),
        related_topics=("scanning", "troubleshooting"),
    ),
    DocTopic(
        topic_id="scanning",
        title="Scanning Workflows",
        category="guide",
        summary="Scan working tree, staged changes, or full Git commit history.",
        body=(
            "Start with the current directory ('sentinel scan .'), check staged "
            "changes before committing ('sentinel scan . --staged'), or inspect "
            "past commits ('sentinel scan . --history')."
        ),
        why_it_matters="Catches credentials before commit and uncovers past leaks.",
        cli_examples=("sentinel scan .", "sentinel scan . --staged", "sentinel scan . --history"),
        related_topics=("git_historical_exposure", "reporting"),
    ),
    DocTopic(
        topic_id="configuration",
        title="Configuration & Policies",
        category="guide",
        summary="Control exclusions, entropy thresholds, and CI failure behavior.",
        body=(
            "Default exclusions live in rules/exclusions/defaults.yaml. Inspect "
            "active runtime settings with 'sentinel config'. Use baselines and "
            "--fail-on severity flags to tune CI policy without hiding findings."
        ),
        why_it_matters="Balances strong security coverage with low noise.",
        cli_examples=("sentinel config", "sentinel rules list"),
        related_topics=("repository_baselines", "integrations"),
    ),
    DocTopic(
        topic_id="reporting",
        title="Reports & Export Formats",
        category="guide",
        summary="Export redacted JSON, SARIF, Markdown, or HTML reports.",
        body=(
            "Every export format redacts detected secret values by default. "
            "Use JSON for scripts, SARIF for GitHub Code Scanning, Markdown for "
            "PR reviews, and HTML for shareable local audits."
        ),
        why_it_matters="Lets teams share evidence safely without re-exposing secrets.",
        cli_examples=(
            "sentinel report . --format json --output sentinel-report.json",
            "sentinel report . --format sarif --output sentinel-report.sarif",
            "sentinel report . --format html --output sentinel-report.html",
        ),
        related_topics=("integrations", "scanning"),
    ),
    DocTopic(
        topic_id="integrations",
        title="CI/CD & Git Hooks",
        category="guide",
        summary="Run SENTINEL in GitHub Actions, GitLab CI, or pre-commit checks.",
        body=(
            "SENTINEL uses explicit exit codes: 0 when no blocking findings are "
            "detected, 1 when findings meet the configured policy threshold, "
            "and 2 for runtime or usage errors."
        ),
        why_it_matters="Prevents new credentials from reaching shared branches.",
        cli_examples=("sentinel scan . --staged", "sentinel scan . --format sarif"),
        related_topics=("repository_baselines", "reporting"),
    ),
    DocTopic(
        topic_id="troubleshooting",
        title="Troubleshooting",
        category="guide",
        summary="Diagnose missing Git, virtual environment, or rule issues.",
        body=(
            "If 'sentinel' is not recognized, activate .venv first. Run "
            "'sentinel doctor' to verify Git availability, Python version, and "
            "rule counts. Binary files and files over the size limit are skipped "
            "safely and reported in the scan summary."
        ),
        why_it_matters="Fast local diagnostics without digging through logs.",
        cli_examples=("sentinel doctor", "sentinel config"),
        related_topics=("installation", "configuration"),
    ),
)

_TOPICS_BY_ID = {topic.topic_id: topic for topic in DOC_TOPICS}


def list_docs(category: str | None = None) -> list[DocTopic]:
    if not category:
        return list(DOC_TOPICS)
    return [t for t in DOC_TOPICS if t.category == category]


def get_doc(topic_id: str) -> DocTopic | None:
    return _TOPICS_BY_ID.get(topic_id.strip().lower().replace("-", "_"))


def search_docs(query: str) -> list[DocTopic]:
    cleaned = query.strip().lower()
    if not cleaned:
        return list(DOC_TOPICS)
    terms = [t for t in cleaned.split() if t]
    scored: list[tuple[int, DocTopic]] = []
    for topic in DOC_TOPICS:
        hay_title = topic.title.lower()
        hay_summary = topic.summary.lower()
        hay_body = f"{topic.body} {topic.why_it_matters} {' '.join(topic.cli_examples)}".lower()
        score = 0
        for term in terms:
            if term in hay_title:
                score += 4
            if term in hay_summary:
                score += 2
            if term in hay_body:
                score += 1
        if score > 0:
            scored.append((score, topic))
    scored.sort(key=lambda item: (-item[0], item[1].title))
    return [topic for _, topic in scored]


def explain_finding_next_step(finding: Finding) -> str:
    """Return a concise, safe next-step recommendation for a single finding."""
    if finding.suppressed:
        return (
            f"Suppressed ({finding.status.value}): {finding.suppression_reason or 'Reviewed.'} "
            "Revisit if the file or context changes."
        )
    if finding.first_seen_commit and not finding.in_working_tree:
        return (
            "Removed from current source, yet present in Git history "
            f"(first seen {finding.first_seen_commit}). If real, rotate the credential "
            "with its provider first — deleting code does not revoke it."
        )
    if finding.severity in (Severity.CRITICAL, Severity.HIGH):
        return (
            "Verify whether this value is real (never paste secrets into external sites). "
            "If genuine, rotate/revoke it immediately, check provider audit logs, then "
            "replace it with an environment variable."
        )
    return (
        "Inspect the file context and detection signals. If it is a harmless placeholder, "
        "record it as a false positive with an explicit reason in your baseline."
    )


def suggest_next_actions(result: ScanResult) -> list[GuidedAction]:
    """Generate safe, context-aware follow-up actions derived from real findings."""
    from sentinel_shared.models import ScanScope

    actions: list[GuidedAction] = []
    findings = result.findings
    total_findings = len(findings)
    urgent = sum(1 for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH))
    already_scanned_history = result.scope in (ScanScope.FULL, ScanScope.HISTORY)
    already_scanned_staged = result.scope == ScanScope.STAGED
    target = result.target_path

    if urgent > 0:
        actions.append(
            GuidedAction(
                label=f"Inspect {urgent} critical/high finding(s)",
                reason=(
                    "Review detection signals in the interactive Findings Inspector and rotate "
                    "any genuine credentials before deleting them from source."
                ),
                command="sentinel (open Findings Inspector)",
            )
        )

    if total_findings > 0:
        if not already_scanned_history:
            actions.append(
                GuidedAction(
                    label="Check Git history exposure",
                    reason=(
                        "Determine when flagged credentials were first committed and whether "
                        "deleted keys remain in repository history."
                    ),
                    command=f'sentinel scan "{target}" --history',
                )
            )
        actions.append(
            GuidedAction(
                label="Export a redacted audit report",
                reason="Share findings safely using HTML, Markdown, JSON, or SARIF with secrets redacted.",
                command=f'sentinel report "{target}" --format html --output sentinel-report.html',
            )
        )
        actions.append(
            GuidedAction(
                label="Learn how to triage false positives",
                reason="Understand confidence vs severity before recording baseline exceptions.",
                command="sentinel docs false_positives",
            )
        )
    else:
        if not already_scanned_history:
            actions.append(
                GuidedAction(
                    label="Scan past Git commits",
                    reason="A clean scan here does not guarantee old commits are free of deleted credentials.",
                    command=f'sentinel scan "{target}" --history',
                )
            )
        if not already_scanned_staged:
            actions.append(
                GuidedAction(
                    label="Check staged Git index before committing",
                    reason="Verify the exact blobs staged in the Git index before running git commit.",
                    command=f'sentinel scan "{target}" --staged',
                )
            )
        if already_scanned_history and already_scanned_staged:
            actions.append(
                GuidedAction(
                    label="Review baseline and pre-commit docs",
                    reason="Keep automated checks active to prevent future accidental leaks.",
                    command="sentinel docs pre_commit",
                )
            )
    return actions
