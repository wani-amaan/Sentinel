"use client";

import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { NavSection, OverviewData } from "@/lib/types";
import { ConfidenceBadge, SeverityBadge, StatusTag } from "./Badges";

export function OverviewView({
  data,
  onNavigate,
  onInspectFinding,
}: {
  data: OverviewData;
  onNavigate: (s: NavSection) => void;
  onInspectFinding: (id: string) => void;
}) {
  const sev = data.unresolved_by_severity;
  const hasMultipleRepos = data.repository_comparison.length >= 2;
  const isEmpty = data.repositories_count === 0 && data.scans_count === 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b pb-4" style={{ borderColor: "var(--border)" }}>
        <div>
          <h1 className="font-heading text-xl font-semibold">Security Overview</h1>
          <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
            Current repository posture derived strictly from local scan records.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate(isEmpty ? "repositories" : "scans")}
          className="px-3.5 py-2 text-xs font-medium text-white"
          style={{ backgroundColor: "var(--accent)" }}
        >
          {isEmpty ? "Register First Repository" : "Run New Scan"}
        </button>
      </div>

      {isEmpty ? (
        <div
          className="border p-6"
          style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
        >
          <h2 className="font-heading text-base font-medium">No repositories scanned yet</h2>
          <p className="mt-2 max-w-2xl text-sm" style={{ color: "var(--text-muted)" }}>
            SENTINEL never fabricates metrics or demo findings. Register a local Git
            repository or directory to run your first working-tree or history scan.
          </p>
          <div className="mt-4 flex flex-wrap gap-3">
            <button
              type="button"
              onClick={() => onNavigate("repositories")}
              className="px-3 py-1.5 text-xs font-medium text-white"
              style={{ backgroundColor: "var(--accent)" }}
            >
              Add Local Repository
            </button>
            <button
              type="button"
              onClick={() => onNavigate("policies")}
              className="border px-3 py-1.5 text-xs"
              style={{ borderColor: "var(--border)", color: "var(--text)" }}
            >
              Read Detection Concepts
            </button>
          </div>
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            {[
              { label: "Repositories", value: data.repositories_count, color: "var(--text)" },
              { label: "Scans Recorded", value: data.scans_count, color: "var(--text)" },
              { label: "Unresolved Findings", value: data.unresolved_count, color: "var(--text)" },
              { label: "Critical / High", value: (sev.critical || 0) + (sev.high || 0), color: "var(--critical)" },
              { label: "Reviewed / Suppressed", value: data.suppressed_count, color: "var(--success)" },
            ].map((item) => (
              <div
                key={item.label}
                className="border px-4 py-3"
                style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
              >
                <div className="text-[10px] font-medium uppercase tracking-[0.09em]" style={{ color: "var(--text-muted)" }}>
                  {item.label}
                </div>
                <div className="tabular mt-1 text-2xl font-semibold" style={{ color: item.color }}>
                  {item.value}
                </div>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div
              className="border p-4 lg:col-span-2"
              style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
            >
              <div className="mb-3 flex items-center justify-between">
                <h2 className="font-heading text-sm font-semibold">Exposure Trend (Discovered vs Resolved)</h2>
                <span className="font-mono-tech text-[11px]" style={{ color: "var(--text-muted)" }}>
                  grouped by scan date
                </span>
              </div>
              {data.trend.length === 0 ? (
                <p className="py-8 text-xs" style={{ color: "var(--text-muted)" }}>
                  Run a scan to populate historical trend data.
                </p>
              ) : (
                <div className="h-56 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.trend}>
                      <CartesianGrid stroke="var(--border)" strokeDasharray="3 3" vertical={false} />
                      <XAxis dataKey="date" tick={{ fill: "var(--text-muted)", fontSize: 11 }} />
                      <YAxis allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "var(--surface)",
                          border: "1px solid var(--border)",
                          fontSize: 12,
                        }}
                      />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      <Bar dataKey="discovered" name="Discovered" fill="var(--high)" />
                      <Bar dataKey="resolved" name="Resolved" fill="var(--success)" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            <div
              className="border p-4"
              style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
            >
              <h2 className="font-heading mb-3 text-sm font-semibold">Recent Scan Activity</h2>
              {data.recent_scans.length === 0 ? (
                <p className="text-xs" style={{ color: "var(--text-muted)" }}>No scans recorded yet.</p>
              ) : (
                <ul className="divide-y" style={{ borderColor: "var(--border)" }}>
                  {data.recent_scans.map((scan) => (
                    <li key={scan.id} className="py-2 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium">{scan.repository_name}</span>
                        <span className="font-mono-tech text-[10px]" style={{ color: "var(--text-muted)" }}>
                          {scan.scope}
                        </span>
                      </div>
                      <div className="font-mono-tech mt-0.5 flex justify-between text-[11px]" style={{ color: "var(--text-muted)" }}>
                        <span>{scan.summary.findings_count} findings / {scan.summary.files_scanned} files</span>
                        <span>{scan.started_at.slice(0, 10)}</span>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          <div
            className="border"
            style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
          >
            <div className="flex items-center justify-between border-b px-4 py-3" style={{ borderColor: "var(--border)" }}>
              <h2 className="font-heading text-sm font-semibold">Priority Unresolved Findings</h2>
              <button
                type="button"
                onClick={() => onNavigate("findings")}
                className="font-mono-tech text-[11px]"
                style={{ color: "var(--accent)" }}
              >
                Open Findings Explorer &rarr;
              </button>
            </div>
            {data.urgent_findings.length === 0 ? (
              <p className="px-4 py-6 text-sm" style={{ color: "var(--text-muted)" }}>
                Zero unresolved findings across recorded scans.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b text-[10px] uppercase tracking-[0.08em]" style={{ borderColor: "var(--border)", color: "var(--text-muted)", backgroundColor: "var(--bg)" }}>
                      <th className="px-4 py-2">Severity</th>
                      <th className="px-4 py-2">Finding</th>
                      <th className="px-4 py-2">Repository</th>
                      <th className="px-4 py-2">Location</th>
                      <th className="px-4 py-2">Confidence</th>
                      <th className="px-4 py-2">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.urgent_findings.map((f) => (
                      <tr
                        key={f.id}
                        onClick={() => onInspectFinding(f.id)}
                        className="cursor-pointer border-b transition-colors hover:opacity-85"
                        style={{ borderColor: "var(--border)" }}
                      >
                        <td className="px-4 py-2.5"><SeverityBadge severity={f.severity} /></td>
                        <td className="px-4 py-2.5 font-medium">{f.title}</td>
                        <td className="px-4 py-2.5">{f.repository_name}</td>
                        <td className="font-mono-tech px-4 py-2.5 text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {f.location.file_path}:{f.location.line_number}
                        </td>
                        <td className="px-4 py-2.5"><ConfidenceBadge level={f.confidence} /></td>
                        <td className="px-4 py-2.5"><StatusTag status={f.status} suppressed={f.suppressed} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {hasMultipleRepos && (
            <div className="border" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
              <div className="border-b px-4 py-3" style={{ borderColor: "var(--border)" }}>
                <h2 className="font-heading text-sm font-semibold">Repository Comparison</h2>
                <p className="mt-0.5 text-xs" style={{ color: "var(--text-muted)" }}>
                  Counts reflect active findings from each repository&apos;s latest scan. Compare scopes before ranking.
                </p>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b text-[10px] uppercase tracking-[0.08em]" style={{ borderColor: "var(--border)", color: "var(--text-muted)", backgroundColor: "var(--bg)" }}>
                      <th className="px-4 py-2">Repository</th>
                      <th className="px-4 py-2">Latest Scope</th>
                      <th className="px-4 py-2">Critical</th>
                      <th className="px-4 py-2">High</th>
                      <th className="px-4 py-2">Total Unresolved</th>
                      <th className="px-4 py-2">Git Exposures</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.repository_comparison.map((row) => (
                      <tr key={row.repository_id} className="border-b tabular" style={{ borderColor: "var(--border)" }}>
                        <td className="px-4 py-2 font-medium">{row.name}</td>
                        <td className="font-mono-tech px-4 py-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {row.latest_scope || "not scanned"}
                        </td>
                        <td className="px-4 py-2" style={{ color: row.unresolved_critical > 0 ? "var(--critical)" : "inherit" }}>
                          {row.unresolved_critical}
                        </td>
                        <td className="px-4 py-2">{row.unresolved_high}</td>
                        <td className="px-4 py-2">{row.unresolved_total}</td>
                        <td className="px-4 py-2">{row.historical_exposures}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
