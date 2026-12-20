export type NavSection =
  | "overview"
  | "repositories"
  | "scans"
  | "findings"
  | "history"
  | "policies"
  | "reports"
  | "settings";

export interface HealthInfo {
  status: string;
  service: string;
  version: string;
  mode: string;
  local_first: boolean;
  rules_loaded: number;
  database_path: string;
}

export interface ScanSummary {
  files_discovered: number;
  files_scanned: number;
  files_skipped_binary: number;
  files_skipped_size: number;
  files_skipped_excluded: number;
  error_count: number;
  findings_count: number;
  findings_by_severity: Record<string, number>;
  elapsed_seconds: number;
}

export interface ScanRecord {
  id: string;
  repository_id: string;
  repository_name: string;
  scope: string;
  status: string;
  started_at: string;
  completed_at: string | null;
  cancelled: boolean;
  error_message: string | null;
  summary: ScanSummary;
}

export interface RepositoryRecord {
  id: string;
  name: string;
  path: string;
  is_git_repo: boolean;
  created_at: string;
  last_scanned_at: string | null;
  scans_count: number;
  unresolved_findings: number;
  unresolved_critical: number;
  unresolved_high: number;
  latest_scan: ScanRecord | null;
}

export interface DetectionSignal {
  method: string;
  signal_id: string;
  label: string;
  detail: string;
  weight: number;
  metadata: Record<string, unknown>;
}

export interface GitCommitRef {
  commit_hash: string;
  short_hash: string;
  author_name: string;
  author_date: string;
  subject: string;
  change_type: string;
}

export interface GitExposureRecord {
  id?: string;
  scan_id?: string;
  repository_id?: string;
  repository_name?: string;
  fingerprint: string;
  rule_id: string;
  first_seen_commit: string;
  first_seen_date: string;
  first_seen_author: string;
  latest_seen_commit: string;
  latest_seen_date: string;
  affected_commits: GitCommitRef[];
  affected_branches: string[];
  file_paths: string[];
  in_working_tree: boolean;
  was_deleted: boolean;
  reappeared: boolean;
  exposure_note: string;
}

export interface FindingRecord {
  id: string;
  scan_id: string;
  repository_id: string;
  repository_name: string;
  finding_id: string;
  fingerprint: string;
  rule_id: string;
  title: string;
  provider: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "informational";
  confidence: "high" | "medium" | "low";
  confidence_score: number;
  confidence_note: string;
  redacted_value: string;
  location: {
    file_path: string;
    line_number: number;
    column_start: number;
    column_end: number;
    variable_name: string | null;
    context_snippet: string;
  };
  signals: DetectionSignal[];
  explanation: string;
  remediation: string;
  next_step: string;
  status: string;
  verification_status: string;
  first_seen_commit: string | null;
  latest_seen_commit: string | null;
  in_working_tree: boolean;
  suppressed: boolean;
  suppression_reason: string | null;
  reviewed_by: string | null;
  created_at: string;
  git_exposure?: GitExposureRecord | null;
}

export interface FindingsPage {
  total: number;
  page: number;
  page_size: number;
  items: FindingRecord[];
}

export interface OverviewData {
  repositories_count: number;
  scans_count: number;
  unresolved_count: number;
  suppressed_count: number;
  unresolved_by_severity: Record<string, number>;
  recent_scans: ScanRecord[];
  urgent_findings: FindingRecord[];
  trend: Array<{ date: string; discovered: number; resolved: number; scans: number }>;
  repository_comparison: Array<{
    repository_id: string;
    name: string;
    is_git_repo: boolean;
    last_scanned_at: string | null;
    latest_scope: string | null;
    unresolved_critical: number;
    unresolved_high: number;
    unresolved_total: number;
    historical_exposures: number;
  }>;
  recent_exposures: GitExposureRecord[];
}

export interface RuleMetadata {
  rule_id: string;
  title: string;
  provider: string;
  category: string;
  default_severity: string;
  base_confidence: string;
  multiline: boolean;
  min_entropy: number | null;
  keywords: string[];
  expected_context: string[];
  false_positive_guidance: string;
  remediation: string;
  tags: string[];
}

export interface DocTopic {
  topic_id: string;
  title: string;
  category: string;
  summary: string;
  body: string;
  why_it_matters: string;
  cli_examples: string[];
  related_topics: string[];
}

export interface SettingsMap {
  theme: string;
  default_max_file_bytes: number;
  default_fail_on: string;
  include_ast: boolean;
  retention_days: number;
}
