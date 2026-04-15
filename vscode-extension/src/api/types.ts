export interface Scan {
  id: string;
  source_type: "git" | "zip" | "files" | "dast" | "pwn" | "github_app";
  source_url: string;
  source_filename: string;
  status:
    | "pending"
    | "cloning"
    | "crawling"
    | "detecting"
    | "scanning"
    | "aggregating"
    | "completed"
    | "failed";
  detected_languages: string[];
  error_message: string;
  created_at: string;
  completed_at: string | null;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  security_score: number | null;
  cvss_max_score: number | null;
  progress: Record<string, unknown>;
}

export interface Finding {
  id: string;
  tool: string;
  rule_id: string;
  file_path: string;
  line_start: number | null;
  line_end: number | null;
  code_snippet: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  owasp_category: string;
  owasp_confidence: string;
  title: string;
  description: string;
  has_fix: boolean;
  fixed_code: string;
  fix_explanation: string;
  fix_pr_url: string;
  status: "open" | "false_positive" | "accepted_risk" | "fixed";
  owasp_recommendation: string;
}

export interface FixResult {
  fixed_code: string;
  fix_explanation: string;
  original_code: string;
  file_path: string;
  line_start: number;
  cached: boolean;
  is_false_positive: boolean;
}

export interface BountyProfile {
  username: string;
  first_name: string;
  last_name: string;
  avatar: string | null;
  total_points: number;
  current_streak: number;
  streak_multiplier: number;
  level: string;
  next_level_points: number | null;
  rank: number | null;
}

export interface DashboardStats {
  total_scans: number;
  total_findings: number;
  average_score: number;
}

export interface ChatRequest {
  message: string;
  history?: Array<{ role: string; content: string }>;
  finding_id?: string;
  lang?: string;
}

export interface ChatResponse {
  reply: string;
}

export interface PaginatedResponse<T> {
  count: number;
  next: string | null;
  previous: string | null;
  results: T[];
}
