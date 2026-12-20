"use client";

import {
  Activity,
  BookOpen,
  FileText,
  FolderGit2,
  GitBranch,
  LayoutDashboard,
  Moon,
  ScanSearch,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from "lucide-react";
import type { ReactNode } from "react";
import type { NavSection } from "@/lib/types";

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof LayoutDashboard }> = [
  { id: "overview", label: "OVERVIEW", icon: LayoutDashboard },
  { id: "repositories", label: "REPOSITORIES", icon: FolderGit2 },
  { id: "scans", label: "SCANS", icon: ScanSearch },
  { id: "findings", label: "FINDINGS", icon: ShieldAlert },
  { id: "history", label: "HISTORY", icon: GitBranch },
  { id: "policies", label: "POLICIES", icon: ShieldCheck },
  { id: "reports", label: "REPORTS", icon: FileText },
  { id: "settings", label: "SETTINGS", icon: Settings },
];

export function AppShell({
  active,
  onSelect,
  theme,
  onToggleTheme,
  apiOnline,
  rulesLoaded,
  children,
}: {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  theme: "light" | "dark";
  onToggleTheme: () => void;
  apiOnline: boolean;
  rulesLoaded: number | null;
  children: ReactNode;
}) {
  const activeLabel = NAV_ITEMS.find((n) => n.id === active)?.label || "OVERVIEW";

  return (
    <div className="flex min-h-screen w-full" style={{ backgroundColor: "var(--bg)", color: "var(--text)" }}>
      <aside
        className="flex w-56 shrink-0 flex-col border-r"
        style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
      >
        <div className="border-b px-4 py-4" style={{ borderColor: "var(--border)" }}>
          <div className="font-mono-tech text-[11px] font-semibold tracking-[0.18em]" style={{ color: "var(--accent)" }}>
            SENTINEL
          </div>
          <div className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
            Know what you&apos;ve exposed.
          </div>
        </div>

        <nav className="flex-1 py-3" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = item.id === active;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelect(item.id)}
                className="flex w-full items-center gap-2.5 border-l-2 px-4 py-2 text-left text-[11px] font-medium tracking-[0.09em] transition-colors"
                style={{
                  borderLeftColor: isActive ? "var(--accent)" : "transparent",
                  backgroundColor: isActive ? "var(--accent-soft)" : "transparent",
                  color: isActive ? "var(--accent)" : "var(--text-muted)",
                }}
              >
                <Icon className="h-3.5 w-3.5 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div
          className="border-t px-4 py-3 text-[11px]"
          style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
        >
          <div className="font-mono-tech flex items-center gap-1.5">
            <Activity className="h-3 w-3" style={{ color: apiOnline ? "var(--success)" : "var(--critical)" }} />
            <span>{apiOnline ? "Local API Connected" : "API Offline"}</span>
          </div>
          {rulesLoaded !== null && (
            <div className="font-mono-tech mt-1 text-[10px]">
              {rulesLoaded} detection rules active
            </div>
          )}
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header
          className="flex h-12 shrink-0 items-center justify-between border-b px-6"
          style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
        >
          <div className="flex items-center gap-2 text-xs">
            <span className="font-mono-tech tracking-[0.06em]" style={{ color: "var(--text-muted)" }}>
              SENTINEL
            </span>
            <span style={{ color: "var(--text-muted)" }}>/</span>
            <span className="font-mono-tech font-medium tracking-[0.08em]">
              {activeLabel}
            </span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onSelect("policies")}
              className="flex items-center gap-1.5 border px-2.5 py-1 text-xs"
              style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
              title="Open built-in security documentation and policies"
            >
              <BookOpen className="h-3.5 w-3.5" />
              <span>Docs</span>
            </button>
            <button
              type="button"
              onClick={onToggleTheme}
              className="flex items-center gap-1.5 border px-2.5 py-1 text-xs"
              style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
              aria-label="Toggle theme"
            >
              {theme === "light" ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
              <span>{theme === "light" ? "Dark" : "Light"}</span>
            </button>
          </div>
        </header>

        <main className="min-w-0 flex-1 overflow-y-auto px-6 py-5">
          {children}
        </main>
      </div>
    </div>
  );
}
