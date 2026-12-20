"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { sentinelApi } from "@/lib/api";
import type { RepositoryRecord } from "@/lib/types";
import { ConfidenceBadge, SeverityBadge, StatusTag } from "./Badges";

export function FindingsView({
  repos,
  initialSelectedId,
}: {
  repos: RepositoryRecord[];
  initialSelectedId: string | null;
}) {
  const qc = useQueryClient();
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("all");
  const [status, setStatus] = useState("all");
  const [repoId, setRepoId] = useState("all");
  const [sort, setSort] = useState("severity");
  const [page, setPage] = useState(1);
  const [selectedId, setSelectedId] = useState<string | null>(initialSelectedId);
  const [showTech, setShowTech] = useState(false);

  const [newStatus, setNewStatus] = useState("false_positive");
  const [reason, setReason] = useState("");
  const [reviewer, setReviewer] = useState("");
  const [reviewMsg, setReviewMsg] = useState<string | null>(null);

  const findingsQuery = useQuery({
    queryKey: ["findings", search, severity, status, repoId, sort, page],
    queryFn: () =>
      sentinelApi.findings({
        q: search,
        severity,
        status,
        repository_id: repoId,
        sort,
        page,
        page_size: 20,
      }),
  });

  const detailQuery = useQuery({
    queryKey: ["finding-detail", selectedId],
    queryFn: () => sentinelApi.findingDetail(selectedId as string),
    enabled: Boolean(selectedId),
  });

  const statusMutation = useMutation({
    mutationFn: () =>
      sentinelApi.updateFindingStatus(selectedId as string, {
        status: newStatus,
        reason,
        reviewed_by: reviewer,
      }),
    onSuccess: () => {
      setReviewMsg("Status saved.");
      setReason("");
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["finding-detail", selectedId] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e: Error) => setReviewMsg(e.message),
  });

  const pageData = findingsQuery.data;
  const totalPages = pageData ? Math.max(1, Math.ceil(pageData.total / pageData.page_size)) : 1;
  const detail = detailQuery.data;

  return (
    <div className="space-y-5">
      <div className="border-b pb-4" style={{ borderColor: "var(--border)" }}>
        <h1 className="font-heading text-xl font-semibold">Findings Explorer</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          All values are redacted by default. Select a finding to inspect evidence, signals, and remediation.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-2 border p-3 md:grid-cols-5" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
        <input
          type="text"
          value={search}
          onChange={(e) => { setSearch(e.target.value); setPage(1); }}
          placeholder="Search title, file, rule, ID..."
          className="border px-2.5 py-1.5 text-xs md:col-span-2"
          style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}
        />
        <select value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }} className="border px-2 py-1.5 text-xs" style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}>
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} className="border px-2 py-1.5 text-xs" style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}>
          <option value="all">All statuses</option>
          <option value="needs_investigation">Needs investigation</option>
          <option value="confirmed">Confirmed</option>
          <option value="false_positive">False positive</option>
          <option value="accepted_risk">Accepted risk</option>
          <option value="resolved">Resolved</option>
        </select>
        <select value={repoId} onChange={(e) => { setRepoId(e.target.value); setPage(1); }} className="border px-2 py-1.5 text-xs" style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}>
          <option value="all">All repositories</option>
          {repos.map((r) => (
            <option key={r.id} value={r.id}>{r.name}</option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-5">
        <div className="border xl:col-span-3" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
          <div className="flex items-center justify-between border-b px-4 py-2 text-[11px]" style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}>
            <span className="tabular">{pageData ? `${pageData.total} matching findings` : "Loading..."}</span>
            <select value={sort} onChange={(e) => setSort(e.target.value)} className="border px-2 py-0.5 text-[11px]" style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}>
              <option value="severity">Sort: Severity</option>
              <option value="confidence">Sort: Confidence</option>
              <option value="file_path">Sort: File path</option>
              <option value="newest">Sort: Newest</option>
            </select>
          </div>
          {!pageData || pageData.items.length === 0 ? (
            <p className="p-6 text-sm" style={{ color: "var(--text-muted)" }}>
              No findings match the current filters.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b text-[10px] uppercase tracking-[0.08em]" style={{ borderColor: "var(--border)", color: "var(--text-muted)", backgroundColor: "var(--bg)" }}>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">Title</th>
                    <th className="px-3 py-2">Location</th>
                    <th className="px-3 py-2">Conf.</th>
                    <th className="px-3 py-2">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {pageData.items.map((item) => (
                    <tr
                      key={item.id}
                      onClick={() => { setSelectedId(item.id); setReviewMsg(null); }}
                      className="cursor-pointer border-b"
                      style={{
                        borderColor: "var(--border)",
                        backgroundColor: item.id === selectedId ? "var(--accent-soft)" : "transparent",
                      }}
                    >
                      <td className="px-3 py-2"><SeverityBadge severity={item.severity} /></td>
                      <td className="px-3 py-2 font-medium">{item.title}</td>
                      <td className="font-mono-tech px-3 py-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
                        {item.location.file_path}:{item.location.line_number}
                      </td>
                      <td className="px-3 py-2"><ConfidenceBadge level={item.confidence} /></td>
                      <td className="px-3 py-2"><StatusTag status={item.status} suppressed={item.suppressed} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="flex items-center justify-between border-t px-4 py-2 text-xs" style={{ borderColor: "var(--border)" }}>
            <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="border px-2 py-1 disabled:opacity-40" style={{ borderColor: "var(--border)" }}>
              Previous
            </button>
            <span className="font-mono-tech tabular text-[11px]" style={{ color: "var(--text-muted)" }}>
              Page {page} / {totalPages}
            </span>
            <button type="button" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)} className="border px-2 py-1 disabled:opacity-40" style={{ borderColor: "var(--border)" }}>
              Next
            </button>
          </div>
        </div>

        <div className="border p-4 xl:col-span-2" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
          {!selectedId || !detail ? (
            <p className="text-sm" style={{ color: "var(--text-muted)" }}>
              Select a finding row to inspect redacted evidence, contributing signals, and remediation steps.
            </p>
          ) : (
            <div className="space-y-4 text-xs">
              <div>
                <div className="font-mono-tech text-[11px]" style={{ color: "var(--text-muted)" }}>
                  {detail.finding_id} &middot; {detail.rule_id}
                </div>
                <h2 className="font-heading mt-1 text-base font-semibold">{detail.title}</h2>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={detail.severity} />
                  <ConfidenceBadge level={detail.confidence} />
                  <StatusTag status={detail.status} suppressed={detail.suppressed} />
                  <span className="font-mono-tech text-[10px]" style={{ color: "var(--text-muted)" }}>
                    verification={detail.verification_status}
                  </span>
                </div>
              </div>

              <div className="border p-2.5" style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)" }}>
                <div className="font-mono-tech text-[11px]" style={{ color: "var(--text-muted)" }}>
                  {detail.location.file_path}:{detail.location.line_number}
                </div>
                <pre className="font-mono-tech mt-1 overflow-x-auto text-[11px]">{detail.location.context_snippet}</pre>
                <div className="font-mono-tech mt-1 text-[10px]" style={{ color: "var(--text-muted)" }}>
                  Redacted value: {detail.redacted_value}
                </div>
              </div>

              <div>
                <div className="mb-1 text-[10px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                  Evidence Signals
                </div>
                <ul className="space-y-1.5">
                  {detail.signals.map((sig, i) => (
                    <li key={i} className="border-l-2 pl-2" style={{ borderLeftColor: "var(--accent-muted)" }}>
                      <span className="font-mono-tech text-[10px]" style={{ color: "var(--accent)" }}>[{sig.method}]</span>{" "}
                      <strong>{sig.label}:</strong> {sig.detail}
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <div className="mb-1 text-[10px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                  Recommended Next Step
                </div>
                <p>{detail.next_step}</p>
              </div>

              <div>
                <button
                  type="button"
                  onClick={() => setShowTech((v) => !v)}
                  className="font-mono-tech border px-2 py-1 text-[11px]"
                  style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
                >
                  {showTech ? "Hide technical details" : "Show technical details"}
                </button>
                {showTech && (
                  <div className="font-mono-tech mt-2 space-y-1 border p-2 text-[10px]" style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)" }}>
                    <div>Fingerprint: {detail.fingerprint}</div>
                    <div>Heuristic score: {detail.confidence_score} ({detail.confidence_note})</div>
                    <div>First commit: {detail.first_seen_commit || "n/a"} | Latest: {detail.latest_seen_commit || "n/a"}</div>
                    <div>In working tree: {String(detail.in_working_tree)}</div>
                  </div>
                )}
              </div>

              <div className="space-y-2 border-t pt-3" style={{ borderColor: "var(--border)" }}>
                <div className="text-[10px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                  Update Review Status
                </div>
                <select value={newStatus} onChange={(e) => setNewStatus(e.target.value)} className="w-full border px-2 py-1.5 text-xs" style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}>
                  <option value="confirmed">Confirmed</option>
                  <option value="false_positive">False positive</option>
                  <option value="accepted_risk">Accepted risk</option>
                  <option value="resolved">Resolved</option>
                  <option value="needs_investigation">Needs investigation</option>
                </select>
                <input
                  type="text"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Explicit reason (required for suppression)"
                  className="w-full border px-2 py-1.5 text-xs"
                  style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}
                />
                <input
                  type="text"
                  value={reviewer}
                  onChange={(e) => setReviewer(e.target.value)}
                  placeholder="Reviewer name (optional)"
                  className="w-full border px-2 py-1.5 text-xs"
                  style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}
                />
                <button
                  type="button"
                  disabled={statusMutation.isPending}
                  onClick={() => statusMutation.mutate()}
                  className="px-3 py-1.5 text-xs font-medium text-white"
                  style={{ backgroundColor: "var(--accent)" }}
                >
                  Save Review Status
                </button>
                {reviewMsg && (
                  <p className="text-xs" style={{ color: reviewMsg === "Status saved." ? "var(--success)" : "var(--critical)" }}>
                    {reviewMsg}
                  </p>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
