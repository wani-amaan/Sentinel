"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { useState } from "react";
import { sentinelApi } from "@/lib/api";
import type { GitExposureRecord, ScanRecord, SettingsMap } from "@/lib/types";
import { SeverityBadge } from "./Badges";

export function HistoryView({ exposures }: { exposures: GitExposureRecord[] }) {
  return (
    <div className="space-y-5">
      <div className="border-b pb-4" style={{ borderColor: "var(--border)" }}>
        <h1 className="font-heading text-xl font-semibold">Git Historical Exposure</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Removing a secret from the current working tree does not revoke it or erase it from past commits.
        </p>
      </div>

      {exposures.length === 0 ? (
        <div className="border p-6 text-sm" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)", color: "var(--text-muted)" }}>
          No historical exposures recorded yet. Run a scan with Git history enabled to build timelines.
        </div>
      ) : (
        <div className="space-y-3">
          {exposures.map((exp, idx) => (
            <article
              key={exp.id || idx}
              className="border p-4 text-xs"
              style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono-tech font-medium">
                  {exp.repository_name ? `${exp.repository_name} — ` : ""}
                  {exp.rule_id}
                </div>
                <div className="font-mono-tech text-[11px]" style={{ color: "var(--text-muted)" }}>
                  {exp.first_seen_commit} &rarr; {exp.latest_seen_commit}
                </div>
              </div>
              <p className="mt-2">{exp.exposure_note}</p>
              <div className="font-mono-tech mt-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
                Branches: {exp.affected_branches.join(", ") || "unknown"} | Files: {exp.file_paths.join(", ")} | Reappeared: {String(exp.reappeared)}
              </div>
              <ul className="mt-3 space-y-1 border-l-2 pl-3" style={{ borderLeftColor: "var(--accent-muted)" }}>
                {exp.affected_commits.map((c, i) => (
                  <li key={`${c.commit_hash}-${i}`} className="font-mono-tech text-[11px]">
                    <span style={{ color: c.change_type === "added" ? "var(--high)" : "var(--info)" }}>
                      [{c.change_type}]
                    </span>{" "}
                    {c.short_hash} &middot; {c.author_date.slice(0, 10)} &middot; {c.author_name} &mdash; {c.subject}
                  </li>
                ))}
              </ul>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}

export function PoliciesView() {
  const [docSearch, setDocSearch] = useState("");
  const rulesQuery = useQuery({ queryKey: ["rules"], queryFn: sentinelApi.rules });
  const docsQuery = useQuery({
    queryKey: ["docs", docSearch],
    queryFn: () => sentinelApi.docs(docSearch),
  });

  return (
    <div className="space-y-6">
      <div className="border-b pb-4" style={{ borderColor: "var(--border)" }}>
        <h1 className="font-heading text-xl font-semibold">Policies, Rules &amp; Documentation</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Active modular detection rules alongside searchable security concepts.
        </p>
      </div>

      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-heading text-sm font-semibold">Built-in Security Guide</h2>
          <input
            type="text"
            value={docSearch}
            onChange={(e) => setDocSearch(e.target.value)}
            placeholder="Search concepts (entropy, rotation, baseline)..."
            className="w-72 border px-2.5 py-1.5 text-xs"
            style={{ borderColor: "var(--border)", backgroundColor: "var(--surface)", color: "var(--text)" }}
          />
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {(docsQuery.data || []).map((topic) => (
            <article key={topic.topic_id} className="border p-4 text-xs" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
              <div className="font-mono-tech text-[10px] uppercase tracking-[0.08em]" style={{ color: "var(--accent)" }}>
                {topic.category}
              </div>
              <h3 className="font-heading mt-0.5 text-sm font-semibold">{topic.title}</h3>
              <p className="mt-1.5">{topic.body}</p>
              <p className="mt-2" style={{ color: "var(--text-muted)" }}>
                <strong>Why it matters:</strong> {topic.why_it_matters}
              </p>
            </article>
          ))}
        </div>
      </section>

      <section className="border" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
        <div className="border-b px-4 py-3 text-sm font-semibold" style={{ borderColor: "var(--border)" }}>
          Loaded Detection Rules ({rulesQuery.data?.length || 0})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b text-[10px] uppercase tracking-[0.08em]" style={{ borderColor: "var(--border)", color: "var(--text-muted)", backgroundColor: "var(--bg)" }}>
                <th className="px-4 py-2">Rule ID</th>
                <th className="px-4 py-2">Provider</th>
                <th className="px-4 py-2">Severity</th>
                <th className="px-4 py-2">Base Conf.</th>
                <th className="px-4 py-2">Title</th>
              </tr>
            </thead>
            <tbody>
              {(rulesQuery.data || []).map((r) => (
                <tr key={r.rule_id} className="border-b" style={{ borderColor: "var(--border)" }}>
                  <td className="font-mono-tech px-4 py-2 text-[11px]">{r.rule_id}</td>
                  <td className="px-4 py-2">{r.provider}</td>
                  <td className="px-4 py-2"><SeverityBadge severity={r.default_severity} /></td>
                  <td className="font-mono-tech px-4 py-2 text-[11px]">{r.base_confidence}</td>
                  <td className="px-4 py-2">{r.title}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

export function ReportsView({ scans }: { scans: ScanRecord[] }) {
  return (
    <div className="space-y-5">
      <div className="border-b pb-4" style={{ borderColor: "var(--border)" }}>
        <h1 className="font-heading text-xl font-semibold">Reports</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Every export redacts secrets by default. HTML reports escape untrusted repository strings.
        </p>
      </div>

      {scans.length === 0 ? (
        <div className="border p-6 text-sm" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)", color: "var(--text-muted)" }}>
          No scans available to export yet.
        </div>
      ) : (
        <div className="border" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b text-[10px] uppercase tracking-[0.08em]" style={{ borderColor: "var(--border)", color: "var(--text-muted)", backgroundColor: "var(--bg)" }}>
                <th className="px-4 py-2">Scan</th>
                <th className="px-4 py-2">Repository</th>
                <th className="px-4 py-2">Findings</th>
                <th className="px-4 py-2">Download Formats</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((scan) => (
                <tr key={scan.id} className="border-b" style={{ borderColor: "var(--border)" }}>
                  <td className="font-mono-tech px-4 py-2.5 text-[11px]">{scan.id}</td>
                  <td className="px-4 py-2.5 font-medium">{scan.repository_name}</td>
                  <td className="tabular px-4 py-2.5">{scan.summary.findings_count}</td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-2">
                      {(["html", "markdown", "json", "sarif"] as const).map((fmt) => (
                        <a
                          key={fmt}
                          href={sentinelApi.reportUrl(scan.id, fmt)}
                          className="font-mono-tech inline-flex items-center gap-1 border px-2 py-1 text-[11px] uppercase"
                          style={{ borderColor: "var(--border)", color: "var(--accent)" }}
                        >
                          <Download className="h-3 w-3" />
                          <span>{fmt}</span>
                        </a>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function SettingsView({
  settings,
  onThemeApplied,
}: {
  settings: SettingsMap | undefined;
  onThemeApplied: (theme: "light" | "dark") => void;
}) {
  const qc = useQueryClient();
  const [msg, setMsg] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: ({ key, value }: { key: string; value: unknown }) =>
      sentinelApi.updateSetting(key, value),
    onSuccess: (updated) => {
      qc.setQueryData(["settings"], updated);
      onThemeApplied(updated.theme === "dark" ? "dark" : "light");
      setMsg("Setting persisted.");
    },
    onError: (e: Error) => setMsg(e.message),
  });

  if (!settings) {
    return <p className="text-sm" style={{ color: "var(--text-muted)" }}>Loading settings...</p>;
  }

  return (
    <div className="space-y-5">
      <div className="border-b pb-4" style={{ borderColor: "var(--border)" }}>
        <h1 className="font-heading text-xl font-semibold">Settings</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Persisted locally in SQLite (.sentinel/sentinel.db). No external telemetry or uploads.
        </p>
      </div>

      <div className="max-w-xl space-y-4 border p-5 text-xs" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
        <div className="flex items-center justify-between">
          <div>
            <div className="font-medium">Interface Theme</div>
            <div style={{ color: "var(--text-muted)" }}>Editorial light theme or neutral charcoal dark mode.</div>
          </div>
          <select
            value={settings.theme}
            onChange={(e) => mutation.mutate({ key: "theme", value: e.target.value })}
            className="border px-2.5 py-1.5 text-xs"
            style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}
          >
            <option value="light">Light (Editorial)</option>
            <option value="dark">Dark (Charcoal)</option>
          </select>
        </div>

        <div className="flex items-center justify-between border-t pt-4" style={{ borderColor: "var(--border)" }}>
          <div>
            <div className="font-medium">Default CI Fail Threshold</div>
            <div style={{ color: "var(--text-muted)" }}>Severity at which CLI scans exit with code 1.</div>
          </div>
          <select
            value={settings.default_fail_on}
            onChange={(e) => mutation.mutate({ key: "default_fail_on", value: e.target.value })}
            className="border px-2.5 py-1.5 text-xs"
            style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}
          >
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="none">None</option>
          </select>
        </div>

        <div className="flex items-center justify-between border-t pt-4" style={{ borderColor: "var(--border)" }}>
          <div>
            <div className="font-medium">Python AST Analysis</div>
            <div style={{ color: "var(--text-muted)" }}>Inspect nested dicts, kwargs, and concatenated string literals.</div>
          </div>
          <input
            type="checkbox"
            checked={settings.include_ast}
            onChange={(e) => mutation.mutate({ key: "include_ast", value: e.target.checked })}
          />
        </div>

        {msg && <p className="font-mono-tech text-[11px]" style={{ color: "var(--success)" }}>{msg}</p>}
      </div>
    </div>
  );
}
