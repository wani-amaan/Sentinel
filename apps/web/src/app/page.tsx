"use client";

import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { FindingsView } from "@/components/ViewsFindings";
import {
  HistoryView,
  PoliciesView,
  ReportsView,
  SettingsView,
} from "@/components/ViewsHistoryPoliciesReportsSettings";
import { OverviewView } from "@/components/ViewsOverview";
import { RepositoriesView, ScansView } from "@/components/ViewsReposScans";
import { sentinelApi } from "@/lib/api";
import type { NavSection } from "@/lib/types";

export default function SentinelWorkspacePage() {
  const [section, setSection] = useState<NavSection>("overview");
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);

  const healthQuery = useQuery({ queryKey: ["health"], queryFn: sentinelApi.health });
  const overviewQuery = useQuery({ queryKey: ["overview"], queryFn: sentinelApi.overview });
  const reposQuery = useQuery({ queryKey: ["repositories"], queryFn: sentinelApi.repositories });
  const scansQuery = useQuery({ queryKey: ["scans"], queryFn: () => sentinelApi.scans() });
  const historyQuery = useQuery({ queryKey: ["history"], queryFn: () => sentinelApi.history() });
  const settingsQuery = useQuery({ queryKey: ["settings"], queryFn: sentinelApi.settings });

  useEffect(() => {
    if (settingsQuery.data?.theme === "dark") setTheme("dark");
    else if (settingsQuery.data?.theme === "light") setTheme("light");
  }, [settingsQuery.data?.theme]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const toggleTheme = async () => {
    const next: "light" | "dark" = theme === "light" ? "dark" : "light";
    setTheme(next);
    try {
      await sentinelApi.updateSetting("theme", next);
    } catch {
      // Keep visual theme toggled locally if API is temporarily offline.
    }
  };

  return (
    <AppShell
      active={section}
      onSelect={setSection}
      theme={theme}
      onToggleTheme={toggleTheme}
      apiOnline={Boolean(healthQuery.data)}
      rulesLoaded={healthQuery.data?.rules_loaded ?? null}
    >
      {healthQuery.isError ? (
        <div
          className="border p-6 text-sm"
          style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
        >
          <h1 className="font-heading text-base font-semibold" style={{ color: "var(--critical)" }}>
            Cannot reach local SENTINEL API
          </h1>
          <p className="mt-2" style={{ color: "var(--text-muted)" }}>
            Start the FastAPI backend in another PowerShell window:
          </p>
          <pre
            className="font-mono-tech mt-3 border p-3 text-xs"
            style={{ backgroundColor: "var(--bg)", borderColor: "var(--border)" }}
          >
            .\.venv\Scripts\uvicorn.exe sentinel_api.main:app --host 127.0.0.1 --port 8000
          </pre>
        </div>
      ) : section === "overview" && overviewQuery.data ? (
        <OverviewView
          data={overviewQuery.data}
          onNavigate={setSection}
          onInspectFinding={(id) => {
            setSelectedFindingId(id);
            setSection("findings");
          }}
        />
      ) : section === "repositories" ? (
        <RepositoriesView repos={reposQuery.data || []} onNavigate={setSection} />
      ) : section === "scans" ? (
        <ScansView repos={reposQuery.data || []} scans={scansQuery.data || []} />
      ) : section === "findings" ? (
        <FindingsView repos={reposQuery.data || []} initialSelectedId={selectedFindingId} />
      ) : section === "history" ? (
        <HistoryView exposures={historyQuery.data || []} />
      ) : section === "policies" ? (
        <PoliciesView />
      ) : section === "reports" ? (
        <ReportsView scans={scansQuery.data || []} />
      ) : section === "settings" ? (
        <SettingsView settings={settingsQuery.data} onThemeApplied={setTheme} />
      ) : (
        <p className="text-sm" style={{ color: "var(--text-muted)" }}>Loading local workspace...</p>
      )}
    </AppShell>
  );
}
