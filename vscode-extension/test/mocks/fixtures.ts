import type {
  BountyProfile,
  Finding,
  FixResult,
  PaginatedResponse,
  Scan,
} from "../../src/api/types";

export const mockScanPending: Scan = {
  id: "aaaa-bbbb-cccc-dddd",
  source_type: "git",
  source_url: "https://github.com/test/repo.git",
  source_filename: "",
  status: "pending",
  detected_languages: [],
  error_message: "",
  created_at: "2026-03-24T10:00:00Z",
  completed_at: null,
  total_findings: 0,
  critical_count: 0,
  high_count: 0,
  medium_count: 0,
  low_count: 0,
  security_score: null,
  cvss_max_score: null,
  progress: {},
};

export const mockScanScanning: Scan = {
  ...mockScanPending,
  status: "scanning",
  detected_languages: ["python", "javascript"],
};

export const mockScanCompleted: Scan = {
  ...mockScanPending,
  status: "completed",
  completed_at: "2026-03-24T10:02:00Z",
  detected_languages: ["python", "javascript"],
  total_findings: 5,
  critical_count: 1,
  high_count: 2,
  medium_count: 1,
  low_count: 1,
  security_score: 72,
  cvss_max_score: 9.8,
};

export const mockScanFailed: Scan = {
  ...mockScanPending,
  status: "failed",
  error_message: "Repository not found",
};

export const mockFindingCritical: Finding = {
  id: "f001",
  tool: "semgrep",
  rule_id: "python.sql-injection",
  file_path: "app/views.py",
  line_start: 42,
  line_end: 42,
  code_snippet: 'cursor.execute(f"SELECT * FROM users WHERE id={user_id}")',
  severity: "critical",
  owasp_category: "A03",
  owasp_confidence: "high",
  title: "SQL Injection vulnerability",
  description: "User input is directly interpolated into SQL query.",
  has_fix: false,
  fixed_code: "",
  fix_explanation: "",
  fix_pr_url: "",
  status: "open",
  owasp_recommendation: "Use parameterized queries.",
};

export const mockFindingHigh: Finding = {
  id: "f002",
  tool: "bandit",
  rule_id: "B106",
  file_path: "app/auth.py",
  line_start: 15,
  line_end: 15,
  code_snippet: 'password = "hardcoded_password"',
  severity: "high",
  owasp_category: "A07",
  owasp_confidence: "high",
  title: "Hardcoded password",
  description: "Possible hardcoded password detected.",
  has_fix: false,
  fixed_code: "",
  fix_explanation: "",
  fix_pr_url: "",
  status: "open",
  owasp_recommendation: "Use environment variables for secrets.",
};

export const mockFindingMedium: Finding = {
  id: "f003",
  tool: "eslint",
  rule_id: "security/detect-eval-with-expression",
  file_path: "src/utils.js",
  line_start: 8,
  line_end: 8,
  code_snippet: "eval(userInput)",
  severity: "medium",
  owasp_category: "A03",
  owasp_confidence: "medium",
  title: "eval() with user input",
  description: "Use of eval with dynamic expression.",
  has_fix: true,
  fixed_code: "// Use safe alternative instead of eval",
  fix_explanation: "Replace eval with a safe JSON parser.",
  fix_pr_url: "",
  status: "open",
  owasp_recommendation: "Avoid eval with user input.",
};

export const mockFindingLow: Finding = {
  id: "f004",
  tool: "semgrep",
  rule_id: "generic.debug-logging",
  file_path: "app/views.py",
  line_start: 100,
  line_end: 100,
  code_snippet: "print(user.password)",
  severity: "low",
  owasp_category: "A09",
  owasp_confidence: "low",
  title: "Sensitive data in debug log",
  description: "Password is logged to stdout.",
  has_fix: false,
  fixed_code: "",
  fix_explanation: "",
  fix_pr_url: "",
  status: "open",
  owasp_recommendation: "Remove sensitive data from logs.",
};

export const mockFindingFixed: Finding = {
  ...mockFindingCritical,
  id: "f005",
  status: "fixed",
};

export const allMockFindings: Finding[] = [
  mockFindingCritical,
  mockFindingHigh,
  mockFindingMedium,
  mockFindingLow,
  mockFindingFixed,
];

export const mockFixResult: FixResult = {
  fixed_code: 'cursor.execute("SELECT * FROM users WHERE id=%s", (user_id,))',
  fix_explanation: "Use parameterized query to prevent SQL injection.",
  original_code: 'cursor.execute(f"SELECT * FROM users WHERE id={user_id}")',
  file_path: "app/views.py",
  line_start: 42,
  cached: false,
  is_false_positive: false,
};

export const mockBountyProfile: BountyProfile = {
  username: "testuser",
  first_name: "Test",
  last_name: "User",
  avatar: null,
  total_points: 1250,
  current_streak: 5,
  streak_multiplier: 1.5,
  level: "Guardian",
  next_level_points: 1500,
  rank: 3,
};

export function paginatedResponse<T>(results: T[]): PaginatedResponse<T> {
  return {
    count: results.length,
    next: null,
    previous: null,
    results,
  };
}
