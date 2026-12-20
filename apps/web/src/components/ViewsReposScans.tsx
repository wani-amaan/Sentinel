"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Play, Trash2 } from "lucide-react";
import { useState } from "react";
import { sentinelApi } from "@/lib/api";
import type { NavSection, RepositoryRecord, ScanRecord } from "@/lib/types";

export function RepositoriesView({
  repos,
  onNavigate,
}: {
  repos: RepositoryRecord[];
  onNavigate: (s: NavSection) => void;
}) {
  const qc = useQueryClient();
  const [pathInput, setPathInput] = useState("");
  const [nameInput, setNameInput] = useState("");
  const [err, setErr] = useState<string | null>(null);

  const addMutation = useMutation({
    mutationFn: () => sentinelApi.createRepository({ path: pathInput.trim(), name: nameInput.trim() || undefined }),
    onSuccess: () => {
      setPathInput("");
      setNameInput("");
      setErr(null);
      qc.invalidateQueries({ queryKey: ["repositories"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  const delMutation = useMutation({
    mutationFn: (id: string) => sentinelApi.deleteRepository(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["repositories"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["history"] });
    },
  });

  const quickScanMutation = useMutation({
    mutationFn: (repoId: string) =>
      sentinelApi.runScan({
        repository_id: repoId,
        scope: "working_tree",
        include_history: false,
        max_commits: 500,
        include_ast: true,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["repositories"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      onNavigate("findings");
    },
    onError: (e: Error) => setErr(e.message),
  });

  return (
    <div className="space-y-6">
      <div className="border-b pb-4" style={{ borderColor: "var(--border)" }}>
        <h1 className="font-heading text-xl font-semibold">Repositories</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Local desktop mode: register directories on this machine for offline secret detection.
        </p>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!pathInput.trim()) {
            setErr("Enter an absolute local directory path.");
            return;
          }
          addMutation.mutate();
        }}
        className="grid grid-cols-1 gap-3 border p-4 md:grid-cols-4"
        style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
      >
        <input
          type="text"
          value={pathInput}
          onChange={(e) => setPathInput(e.target.value)}
          placeholder="C:\Users\amaan\Documents\DOCUMENTS-REPO\Sentinel"
          className="font-mono-tech border px-3 py-2 text-xs md:col-span-2"
          style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}
        />
        <input
          type="text"
          value={nameInput}
          onChange={(e) => setNameInput(e.target.value)}
          placeholder="Display name (optional)"
          className="border px-3 py-2 text-xs"
          style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}
        />
        <button
          type="submit"
          disabled={addMutation.isPending}
          className="px-3 py-2 text-xs font-medium text-white disabled:opacity-50"
          style={{ backgroundColor: "var(--accent)" }}
        >
          {addMutation.isPending ? "Registering..." : "Add Repository"}
        </button>
        {err && (
          <p className="text-xs md:col-span-4" style={{ color: "var(--critical)" }}>
            {err}
          </p>
        )}
      </form>

      <div className="border" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
        {repos.length === 0 ? (
          <p className="p-6 text-sm" style={{ color: "var(--text-muted)" }}>
            No repositories registered yet. Paste a local folder path above to begin.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b text-[10px] uppercase tracking-[0.08em]" style={{ borderColor: "var(--border)", color: "var(--text-muted)", backgroundColor: "var(--bg)" }}>
                  <th className="px-4 py-2">Name</th>
                  <th className="px-4 py-2">Local Path</th>
                  <th className="px-4 py-2">Git</th>
                  <th className="px-4 py-2">Scans</th>
                  <th className="px-4 py-2">Unresolved</th>
                  <th className="px-4 py-2">Actions</th>
                </tr>
              </thead>
              <tbody>
                {repos.map((repo) => (
                  <tr key={repo.id} className="border-b" style={{ borderColor: "var(--border)" }}>
                    <td className="px-4 py-2.5 font-medium">{repo.name}</td>
                    <td className="font-mono-tech px-4 py-2.5 text-[11px]" style={{ color: "var(--text-muted)" }}>
                      {repo.path}
                    </td>
                    <td className="font-mono-tech px-4 py-2.5 text-[11px]">
                      {repo.is_git_repo ? "yes" : "no"}
                    </td>
                    <td className="tabular px-4 py-2.5">{repo.scans_count}</td>
                    <td className="tabular px-4 py-2.5">{repo.unresolved_findings}</td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => quickScanMutation.mutate(repo.id)}
                          disabled={quickScanMutation.isPending}
                          className="flex items-center gap-1 border px-2 py-1 text-[11px]"
                          style={{ borderColor: "var(--accent)", color: "var(--accent)" }}
                        >
                          <Play className="h-3 w-3" />
                          <span>Scan</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => delMutation.mutate(repo.id)}
                          className="flex items-center gap-1 border px-2 py-1 text-[11px]"
                          style={{ borderColor: "var(--border)", color: "var(--critical)" }}
                          title="Remove repository and its scan records"
                        >
                          <Trash2 className="h-3 w-3" />
                          <span>Remove</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export function ScansView({
  repos,
  scans,
}: {
  repos: RepositoryRecord[];
  scans: ScanRecord[];
}) {
  const qc = useQueryClient();
  const [repoId, setRepoId] = useState(repos[0]?.id || "");
  const [scope, setScope] = useState("working_tree");
  const [includeHistory, setIncludeHistory] = useState(false);
  const [includeAst, setIncludeAst] = useState(true);
  const [maxCommits, setMaxCommits] = useState(500);
  const [msg, setMsg] = useState<string | null>(null);

  const selectedRepoId = repoId || repos[0]?.id || "";

  const scanMutation = useMutation({
    mutationFn: () =>
      sentinelApi.runScan({
        repository_id: selectedRepoId,
        scope,
        include_history: includeHistory || scope === "full",
        max_commits: maxCommits,
        include_ast: includeAst,
      }),
    onSuccess: (scan) => {
      setMsg(
        `Scan ${scan.id} completed: ${scan.summary.files_scanned} files scanned, ${scan.summary.findings_count} findings in ${scan.summary.elapsed_seconds.toFixed(3)}s.`
      );
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.invalidateQueries({ queryKey: ["repositories"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["history"] });
    },
    onError: (e: Error) => setMsg(`Error: ${e.message}`),
  });

  return (
    <div className="space-y-6">
      <div className="border-b pb-4" style={{ borderColor: "var(--border)" }}>
        <h1 className="font-heading text-xl font-semibold">Scans</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
          Configure scope, Git history traversal, and Python AST analysis. No progress bars are faked.
        </p>
      </div>

      <div className="space-y-4 border p-4" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <label className="text-xs">
            <div className="mb-1 text-[10px] uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
              Repository
            </div>
            <select
              value={selectedRepoId}
              onChange={(e) => setRepoId(e.target.value)}
              className="w-full border px-2.5 py-2 text-xs"
              style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}
            >
              {repos.length === 0 ? (
                <option value="">No repositories registered</option>
              ) : (
                repos.map((r) => (
                  <option key={r.id} value={r.id}>{r.name}</option>
                ))
              )}
            </select>
          </label>

          <label className="text-xs">
            <div className="mb-1 text-[10px] uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
              Scan Scope
            </div>
            <select
              value={scope}
              onChange={(e) => setScope(e.target.value)}
              className="w-full border px-2.5 py-2 text-xs"
              style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}
            >
              <option value="working_tree">Working tree (current files)</option>
              <option value="full">Full (working tree + Git history)</option>
              <option value="staged">Staged Git diff additions</option>
              <option value="unstaged">Unstaged Git diff additions</option>
            </select>
          </label>

          <label className="text-xs">
            <div className="mb-1 text-[10px] uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
              Max Commits (history)
            </div>
            <input
              type="number"
              min={1}
              max={5000}
              value={maxCommits}
              onChange={(e) => setMaxCommits(Number(e.target.value) || 500)}
              className="w-full border px-2.5 py-2 text-xs"
              style={{ borderColor: "var(--border)", backgroundColor: "var(--bg)", color: "var(--text)" }}
            />
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-6 text-xs">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={includeHistory || scope === "full"}
              disabled={scope === "full"}
              onChange={(e) => setIncludeHistory(e.target.checked)}
            />
            <span>Include Git history exposure analysis</span>
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={includeAst}
              onChange={(e) => setIncludeAst(e.target.checked)}
            />
            <span>Enable Python AST literal analysis</span>
          </label>
        </div>

        <div className="flex items-center gap-4">
          <button
            type="button"
            disabled={!selectedRepoId || scanMutation.isPending}
            onClick={() => scanMutation.mutate()}
            className="px-4 py-2 text-xs font-medium text-white disabled:opacity-50"
            style={{ backgroundColor: "var(--accent)" }}
          >
            {scanMutation.isPending ? "Scanning repository..." : "Start Scan"}
          </button>
          {msg && <span className="font-mono-tech text-xs" style={{ color: msg.startsWith("Error:") ? "var(--critical)" : "var(--success)" }}>{msg}</span>}
        </div>
      </div>

      <div className="border" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
        <div className="border-b px-4 py-3 text-sm font-semibold" style={{ borderColor: "var(--border)" }}>
          Recorded Scans
        </div>
        {scans.length === 0 ? (
          <p className="p-6 text-sm" style={{ color: "var(--text-muted)" }}>No scans recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b text-[10px] uppercase tracking-[0.08em]" style={{ borderColor: "var(--border)", color: "var(--text-muted)", backgroundColor: "var(--bg)" }}>
                  <th className="px-4 py-2">Scan ID</th>
                  <th className="px-4 py-2">Repository</th>
                  <th className="px-4 py-2">Scope</th>
                  <th className="px-4 py-2">Files</th>
                  <th className="px-4 py-2">Skipped (B/S/E)</th>
                  <th className="px-4 py-2">Findings</th>
                  <th className="px-4 py-2">Elapsed</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="border-b tabular" style={{ borderColor: "var(--border)" }}>
                    <td className="font-mono-tech px-4 py-2 text-[11px]">{s.id}</td>
                    <td className="px-4 py-2 font-medium">{s.repository_name}</td>
                    <td className="font-mono-tech px-4 py-2 text-[11px]">{s.scope}</td>
                    <td className="px-4 py-2">{s.summary.files_scanned}/{s.summary.files_discovered}</td>
                    <td className="font-mono-tech px-4 py-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
                      {s.summary.files_skipped_binary}/{s.summary.files_skipped_size}/{s.summary.files_skipped_excluded}
                    </td>
                    <td className="px-4 py-2">{s.summary.findings_count}</td>
                    <td className="font-mono-tech px-4 py-2 text-[11px]">{s.summary.elapsed_seconds.toFixed(3)}s</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
