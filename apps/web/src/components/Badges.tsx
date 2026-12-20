"use client";

const SEV_COLORS: Record<string, string> = {
  critical: "var(--critical)",
  high: "var(--high)",
  medium: "var(--medium)",
  low: "var(--info)",
  informational: "var(--text-muted)",
};

export function SeverityBadge({ severity }: { severity: string }) {
  const color = SEV_COLORS[severity.toLowerCase()] || "var(--text-muted)";
  return (
    <span
      className="font-mono-tech inline-flex items-center border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-[0.06em]"
      style={{ color, borderColor: color }}
    >
      {severity}
    </span>
  );
}

export function ConfidenceBadge({ level }: { level: string }) {
  const color =
    level === "high"
      ? "var(--accent)"
      : level === "medium"
        ? "var(--medium)"
        : "var(--text-muted)";
  return (
    <span
      className="font-mono-tech text-[11px] uppercase tracking-[0.04em]"
      style={{ color }}
    >
      {level}
    </span>
  );
}

export function StatusTag({ status, suppressed }: { status: string; suppressed?: boolean }) {
  const label = status.replace(/_/g, " ");
  const color = suppressed
    ? "var(--text-muted)"
    : status === "confirmed"
      ? "var(--critical)"
      : "var(--info)";
  return (
    <span
      className="font-mono-tech inline-block border px-1.5 py-0.5 text-[10px] uppercase tracking-[0.04em]"
      style={{ color, borderColor: "var(--border)", backgroundColor: "var(--surface-subtle)" }}
    >
      {label}
    </span>
  );
}
