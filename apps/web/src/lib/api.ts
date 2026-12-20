import type {
  DocTopic,
  FindingRecord,
  FindingsPage,
  GitExposureRecord,
  HealthInfo,
  OverviewData,
  RepositoryRecord,
  RuleMetadata,
  ScanRecord,
  SettingsMap,
} from "./types";

export const API_BASE =
  process.env.NEXT_PUBLIC_SENTINEL_API_URL || "http://127.0.0.1:8000";

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      // Keep generic HTTP message if response is non-JSON.
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const sentinelApi = {
  health: () => requestJson<HealthInfo>("/api/health"),
  overview: () => requestJson<OverviewData>("/api/overview"),
  repositories: () => requestJson<RepositoryRecord[]>("/api/repositories"),
  createRepository: (payload: { path: string; name?: string }) =>
    requestJson<RepositoryRecord>("/api/repositories", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteRepository: (repoId: string) =>
    requestJson<{ deleted: string }>(`/api/repositories/${repoId}`, {
      method: "DELETE",
    }),
  scans: (repositoryId?: string) =>
    requestJson<ScanRecord[]>(
      repositoryId
        ? `/api/scans?repository_id=${encodeURIComponent(repositoryId)}`
        : "/api/scans"
    ),
  runScan: (payload: {
    repository_id: string;
    scope: string;
    include_history: boolean;
    max_commits: number;
    include_ast: boolean;
  }) =>
    requestJson<ScanRecord>("/api/scans", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  findings: (params: Record<string, string | number | boolean | undefined>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "" && v !== "all") {
        qs.set(k, String(v));
      }
    });
    return requestJson<FindingsPage>(`/api/findings?${qs.toString()}`);
  },
  findingDetail: (id: string) => requestJson<FindingRecord>(`/api/findings/${encodeURIComponent(id)}`),
  updateFindingStatus: (
    id: string,
    payload: { status: string; reason: string; reviewed_by: string }
  ) =>
    requestJson<FindingRecord>(`/api/findings/${encodeURIComponent(id)}/status`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  history: (repositoryId?: string) =>
    requestJson<GitExposureRecord[]>(
      repositoryId
        ? `/api/history?repository_id=${encodeURIComponent(repositoryId)}`
        : "/api/history"
    ),
  rules: () => requestJson<RuleMetadata[]>("/api/rules"),
  docs: (query?: string) =>
    requestJson<DocTopic[]>(
      query ? `/api/docs?q=${encodeURIComponent(query)}` : "/api/docs"
    ),
  settings: () => requestJson<SettingsMap>("/api/settings"),
  updateSetting: (key: string, value: unknown) =>
    requestJson<SettingsMap>(`/api/settings/${encodeURIComponent(key)}`, {
      method: "PUT",
      body: JSON.stringify({ value }),
    }),
  reportUrl: (scanId: string, format: "html" | "markdown" | "json" | "sarif") =>
    `${API_BASE}/api/reports/${encodeURIComponent(scanId)}?format=${format}`,
};
