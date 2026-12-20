"""Redacted report exporters for JSON, SARIF 2.1.0, Markdown, and offline HTML.

Finding objects never hold raw credential values, and HTML output escapes all
repository-controlled strings to prevent script injection when opened locally.
"""

from __future__ import annotations

from enum import Enum
import html
import json
from pathlib import Path
from typing import Sequence

from sentinel_detectors.rules import RuleDefinition
from sentinel_git_analysis.forensics import GitExposure
from sentinel_intelligence.education import explain_finding_next_step, suggest_next_actions
from sentinel_shared.models import Finding, ScanResult, Severity


class SupportedFormat(str, Enum):
    """Supported report output formats."""

    JSON = "json"
    SARIF = "sarif"
    MARKDOWN = "markdown"
    HTML = "html"


_SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFORMATIONAL: "note",
}

_HTML_SEVERITY_COLOR: dict[Severity, str] = {
    Severity.CRITICAL: "#B42318",
    Severity.HIGH: "#B54708",
    Severity.MEDIUM: "#8A6A19",
    Severity.LOW: "#315D78",
    Severity.INFORMATIONAL: "#737970",
}


def render_json(
    result: ScanResult,
    *,
    exposures: Sequence[GitExposure] = (),
) -> str:
    """Render a machine-readable redacted JSON report."""
    payload = {
        "schema_version": "1.0",
        "tool": {
            "name": "SENTINEL",
            "version": "0.1.0",
            "positioning": "Know what you've exposed.",
        },
        "scan": result.to_dict(),
        "git_exposures": [e.to_dict() for e in exposures],
        "guided_actions": [a.to_dict() for a in suggest_next_actions(result)],
        "privacy_note": (
            "All candidate credential values are redacted by default. "
            "Fingerprints use keyed HMAC-SHA256."
        ),
    }
    return json.dumps(payload, indent=2) + "\n"


def render_sarif(
    result: ScanResult,
    *,
    rules: Sequence[RuleDefinition] = (),
) -> str:
    """Render a SARIF 2.1.0 report suitable for GitHub Code Scanning and CI."""
    rule_defs = []
    seen_rule_ids: set[str] = set()

    for rule in rules:
        if rule.rule_id in seen_rule_ids:
            continue
        seen_rule_ids.add(rule.rule_id)
        rule_defs.append(
            {
                "id": rule.rule_id,
                "name": rule.title,
                "shortDescription": {"text": rule.title},
                "fullDescription": {
                    "text": rule.false_positive_guidance.strip() or rule.title
                },
                "help": {"text": rule.remediation.strip() or "Rotate if genuine."},
                "defaultConfiguration": {
                    "level": _SARIF_LEVEL_MAP[rule.default_severity]
                },
                "properties": {
                    "provider": rule.provider,
                    "category": rule.category,
                    "tags": list(rule.tags),
                },
            }
        )

    for finding in result.findings:
        if finding.rule_id in seen_rule_ids:
            continue
        seen_rule_ids.add(finding.rule_id)
        rule_defs.append(
            {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "help": {"text": finding.remediation},
                "defaultConfiguration": {
                    "level": _SARIF_LEVEL_MAP[finding.severity]
                },
            }
        )

    sarif_results = []
    for finding in result.findings:
        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL_MAP[finding.severity],
                "message": {
                    "text": (
                        f"{finding.title} (severity={finding.severity.value}, "
                        f"confidence={finding.confidence.value}, "
                        f"redacted={finding.redacted_value}). {finding.explanation}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.location.file_path.replace("\\", "/")
                            },
                            "region": {
                                "startLine": max(1, finding.location.line_number),
                                "startColumn": max(1, finding.location.column_start),
                                "endColumn": max(
                                    max(1, finding.location.column_start),
                                    finding.location.column_end,
                                ),
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "sentinelHmacV1": finding.fingerprint,
                },
                "properties": {
                    "findingId": finding.finding_id,
                    "severity": finding.severity.value,
                    "confidence": finding.confidence.value,
                    "status": finding.status.value,
                    "verificationStatus": finding.verification_status.value,
                    "suppressed": finding.suppressed,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SENTINEL",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/wani-amaan/Sentinel",
                        "rules": rule_defs,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": not result.cancelled,
                        "startTimeUtc": result.started_at,
                        "endTimeUtc": result.completed_at,
                    }
                ],
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2) + "\n"


def render_markdown(
    result: ScanResult,
    *,
    exposures: Sequence[GitExposure] = (),
) -> str:
    """Render a concise, readable Markdown security audit report."""
    s = result.summary
    lines: list[str] = [
        "# SENTINEL Security Scan Report",
        "",
        f"- **Scan ID**: {result.scan_id}",
        f"- **Target**: {result.target_path}",
        f"- **Scope**: {result.scope.value}",
        f"- **Completed**: {result.completed_at}",
        f"- **Files scanned**: {s.files_scanned} (discovered {s.files_discovered}, "
        f"binary skipped {s.files_skipped_binary}, size skipped {s.files_skipped_size}, "
        f"excluded {s.files_skipped_excluded})",
        f"- **Elapsed**: {s.elapsed_seconds:.3f}s",
        f"- **Findings**: {s.findings_count} "
        f"(critical={s.findings_by_severity.get('critical', 0)}, "
        f"high={s.findings_by_severity.get('high', 0)}, "
        f"medium={s.findings_by_severity.get('medium', 0)}, "
        f"low={s.findings_by_severity.get('low', 0)}, "
        f"informational={s.findings_by_severity.get('informational', 0)})",
        "",
        "> All candidate credential values are redacted by default. Removing a value from current source does not revoke it or erase it from Git history.",
        "",
    ]

    if not result.findings:
        lines.extend(["## Findings", "", "No findings detected in the selected scan scope.", ""])
    else:
        lines.extend(
            [
                "## Findings",
                "",
                "| ID | Severity | Confidence | Title | Location | Redacted | Status |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in result.findings:
            loc = f"{f.location.file_path}:{f.location.line_number}"
            lines.append(
                f"| {f.finding_id} | {f.severity.value} | {f.confidence.value} | "
                f"{f.title} | {loc} | {f.redacted_value} | {f.status.value} |"
            )
        lines.append("")
        lines.extend(["## Detailed Evidence & Remediation", ""])
        for f in result.findings:
            lines.extend(
                [
                    f"### {f.finding_id} — {f.title}",
                    f"- **Location**: {f.location.file_path}:{f.location.line_number}",
                    f"- **Severity / Confidence**: {f.severity.value} / {f.confidence.value} (heuristic score {f.confidence_score:.2f})",
                    f"- **Verification**: {f.verification_status.value}",
                    f"- **Explanation**: {f.explanation}",
                    f"- **Next step**: {explain_finding_next_step(f)}",
                    f"- **Remediation**: {f.remediation}",
                    "- **Signals**:",
                ]
            )
            for sig in f.signals:
                lines.append(f"  - [{sig.method.value}] {sig.label}: {sig.detail}")
            lines.append("")

    if exposures:
        lines.extend(["## Git Historical Exposures", ""])
        for exp in exposures:
            branches = ", ".join(exp.affected_branches) or "unknown"
            lines.extend(
                [
                    f"- **{exp.rule_id}** ({exp.first_seen_commit} -> {exp.latest_seen_commit}, "
                    f"branches: {branches}, in_working_tree={exp.in_working_tree}): {exp.exposure_note}",
                ]
            )
        lines.append("")

    lines.extend(["## Recommended Next Actions", ""])
    for action in suggest_next_actions(result):
        lines.append(f"- **{action.label}**: {action.reason} ({action.command})")
    lines.append("")
    return "\n".join(lines)


def render_html(
    result: ScanResult,
    *,
    exposures: Sequence[GitExposure] = (),
) -> str:
    """Render a self-contained offline HTML report with strict HTML escaping."""
    esc = lambda value: html.escape(str(value), quote=True)
    s = result.summary

    rows_html: list[str] = []
    details_html: list[str] = []
    for f in result.findings:
        sev_color = _HTML_SEVERITY_COLOR.get(f.severity, "#737970")
        loc = f"{f.location.file_path}:{f.location.line_number}"
        rows_html.append(
            "<tr>"
            f'<td class="mono">{esc(f.finding_id)}</td>'
            f'<td><span class="sev" style="color:{sev_color};border-color:{sev_color}">{esc(f.severity.value.upper())}</span></td>'
            f'<td class="mono">{esc(f.confidence.value)}</td>'
            f"<td>{esc(f.title)}</td>"
            f'<td class="mono">{esc(loc)}</td>'
            f'<td class="mono">{esc(f.redacted_value)}</td>'
            f'<td class="mono">{esc(f.status.value)}</td>'
            "</tr>"
        )
        sig_items = "".join(
            f'<li><span class="mono">[{esc(sig.method.value)}]</span> '
            f"<strong>{esc(sig.label)}:</strong> {esc(sig.detail)}</li>"
            for sig in f.signals
        )
        details_html.append(
            '<article class="detail">'
            f'<div class="detail-head"><span class="mono">{esc(f.finding_id)}</span>'
            f'<h3>{esc(f.title)}</h3></div>'
            f'<p class="meta mono">{esc(loc)} | severity={esc(f.severity.value)} | '
            f'confidence={esc(f.confidence.value)} ({f.confidence_score:.2f} heuristic) | '
            f'verification={esc(f.verification_status.value)}</p>'
            f'<pre class="snippet">{esc(f.location.context_snippet)}</pre>'
            f"<p>{esc(f.explanation)}</p>"
            f"<ul>{sig_items}</ul>"
            f'<p><strong>Recommended next step:</strong> {esc(explain_finding_next_step(f))}</p>'
            f'<p><strong>Remediation:</strong> {esc(f.remediation)}</p>'
            "</article>"
        )

    findings_section = (
        '<p class="empty">No findings detected in the selected scan scope.</p>'
        if not result.findings
        else (
            '<table><thead><tr><th>ID</th><th>Severity</th><th>Confidence</th>'
            '<th>Finding</th><th>Location</th><th>Redacted Value</th><th>Status</th></tr></thead>'
            f'<tbody>{"".join(rows_html)}</tbody></table>'
            f'<section><h2>Evidence &amp; Remediation</h2>{"".join(details_html)}</section>'
        )
    )

    exp_section = ""
    if exposures:
        items = "".join(
            "<li>"
            f'<span class="mono">{esc(e.rule_id)}</span> '
            f'({esc(e.first_seen_commit)} &rarr; {esc(e.latest_seen_commit)}, '
            f'branches: {esc(", ".join(e.affected_branches) or "unknown")}): '
            f"{esc(e.exposure_note)}"
            "</li>"
            for e in exposures
        )
        exp_section = f"<section><h2>Git Historical Exposures</h2><ul>{items}</ul></section>"

    return (
        "<!doctype html>"
        '<html lang="en"><head><meta charset="utf-8">'
        f"<title>SENTINEL Report — {esc(result.scan_id)}</title>"
        "<style>"
        "body{margin:0;padding:32px;background:#F7F7F4;color:#202521;"
        "font-family:'Inter','Segoe UI',system-ui,sans-serif;line-height:1.5;font-size:14px}"
        ".wrap{max-width:1120px;margin:0 auto}"
        "header{border-bottom:1px solid #E5E7E2;padding-bottom:16px;margin-bottom:24px}"
        ".brand{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:#245C4A;font-weight:600}"
        "h1{margin:4px 0 6px;font-size:24px;font-weight:600;color:#202521}"
        "h2{font-size:16px;margin:28px 0 12px;border-bottom:1px solid #E5E7E2;padding-bottom:6px}"
        "h3{font-size:15px;margin:0}"
        ".sub{color:#737970;margin:0}"
        ".mono{font-family:'IBM Plex Mono',Consolas,monospace;font-size:12px}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:16px 0}"
        ".stat{background:#FFFFFF;border:1px solid #E5E7E2;padding:12px 14px}"
        ".stat .lbl{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:#737970}"
        ".stat .val{font-size:20px;font-weight:600;font-variant-numeric:tabular-nums;margin-top:2px}"
        ".notice{background:#FFFFFF;border-left:3px solid #245C4A;border-top:1px solid #E5E7E2;"
        "border-right:1px solid #E5E7E2;border-bottom:1px solid #E5E7E2;padding:10px 14px;color:#202521;margin:16px 0}"
        "table{width:100%;border-collapse:collapse;background:#FFFFFF;border:1px solid #E5E7E2}"
        "th,td{padding:9px 10px;border-bottom:1px solid #E5E7E2;text-align:left;vertical-align:top}"
        "th{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:#737970;background:#F7F7F4}"
        ".sev{display:inline-block;border:1px solid;padding:1px 6px;font-size:10px;font-weight:600;letter-spacing:.06em}"
        ".detail{background:#FFFFFF;border:1px solid #E5E7E2;padding:16px;margin-bottom:14px}"
        ".detail-head{display:flex;gap:12px;align-items:baseline;margin-bottom:6px}"
        ".meta{color:#737970;margin:0 0 10px}"
        ".snippet{background:#F7F7F4;border:1px solid #E5E7E2;padding:10px;overflow-x:auto;font-family:'IBM Plex Mono',Consolas,monospace;font-size:12px}"
        ".empty{background:#FFFFFF;border:1px solid #E5E7E2;padding:20px;color:#737970}"
        "footer{margin-top:32px;border-top:1px solid #E5E7E2;padding-top:12px;color:#737970;font-size:12px}"
        "</style></head><body><div class=\"wrap\">"
        '<header><div class="brand">SENTINEL &middot; Detect. Understand. Prevent.</div>'
        f"<h1>Security Scan Report &mdash; {esc(result.scan_id)}</h1>"
        f'<p class="sub mono">target={esc(result.target_path)} | scope={esc(result.scope.value)} | '
        f"completed={esc(result.completed_at)} | elapsed={s.elapsed_seconds:.3f}s</p></header>"
        '<div class="grid">'
        f'<div class="stat"><div class="lbl">Files Scanned</div><div class="val">{s.files_scanned}</div></div>'
        f'<div class="stat"><div class="lbl">Total Findings</div><div class="val">{s.findings_count}</div></div>'
        f'<div class="stat"><div class="lbl">Critical / High</div><div class="val">{s.findings_by_severity.get("critical", 0) + s.findings_by_severity.get("high", 0)}</div></div>'
        f'<div class="stat"><div class="lbl">Skipped (Bin/Size/Excl)</div><div class="val">{s.files_skipped_binary}/{s.files_skipped_size}/{s.files_skipped_excluded}</div></div>'
        "</div>"
        '<div class="notice"><strong>Privacy &amp; Safety:</strong> All detected credential values are redacted by default. '
        "Static analysis cannot prove whether a credential is currently active, and removing code does not revoke a secret or remove it from Git history.</div>"
        f"<section><h2>Findings Summary</h2>{findings_section}</section>"
        f"{exp_section}"
        "<footer>Generated locally by SENTINEL v0.1.0. No source code or secrets were transmitted.</footer>"
        "</div></body></html>\n"
    )


def export_report(
    result: ScanResult,
    fmt: SupportedFormat | str,
    *,
    output_path: str | Path | None = None,
    exposures: Sequence[GitExposure] = (),
    rules: Sequence[RuleDefinition] = (),
) -> str:
    """Render a report in the requested format and optionally write it to disk."""
    parsed = fmt if isinstance(fmt, SupportedFormat) else SupportedFormat(str(fmt).lower())
    if parsed == SupportedFormat.JSON:
        rendered = render_json(result, exposures=exposures)
    elif parsed == SupportedFormat.SARIF:
        rendered = render_sarif(result, rules=rules)
    elif parsed == SupportedFormat.MARKDOWN:
        rendered = render_markdown(result, exposures=exposures)
    else:
        rendered = render_html(result, exposures=exposures)

    if output_path is not None:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered, encoding="utf-8")
    return rendered
