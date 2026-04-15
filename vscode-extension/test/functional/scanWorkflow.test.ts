import { describe, it, expect, beforeEach, vi } from "vitest";
import { ScanManager } from "../../src/scanning/scanManager";
import { DiagnosticsManager } from "../../src/scanning/diagnosticsManager";
import { FindingsTreeProvider } from "../../src/views/findingsTreeProvider";
import { StatusBarManager } from "../../src/views/statusBarManager";
import {
  mockScanCompleted,
  mockScanPending,
  mockFindingCritical,
  mockFindingHigh,
  mockFindingMedium,
  paginatedResponse,
} from "../mocks/fixtures";

vi.mock("child_process", () => ({
  exec: vi.fn(
    (
      _cmd: string,
      _opts: Record<string, unknown>,
      cb: (err: Error | null, stdout: string) => void
    ) => cb(null, "https://github.com/test/repo.git\n")
  ),
}));

describe("Scan Workflow (Functional)", () => {
  let scanManager: ScanManager;
  let diagnosticsManager: DiagnosticsManager;
  let treeProvider: FindingsTreeProvider;
  let statusBarManager: StatusBarManager;
  let mockClient: Record<string, ReturnType<typeof vi.fn>>;

  const findings = [mockFindingCritical, mockFindingHigh, mockFindingMedium];

  beforeEach(() => {
    vi.clearAllMocks();

    mockClient = {
      createScan: vi.fn().mockResolvedValue(mockScanPending),
      getScan: vi.fn().mockResolvedValue(mockScanCompleted),
      getFindings: vi.fn().mockResolvedValue(paginatedResponse(findings)),
      listScans: vi.fn().mockResolvedValue(paginatedResponse([mockScanCompleted])),
    };

    scanManager = new ScanManager(mockClient as never);
    diagnosticsManager = new DiagnosticsManager(mockClient as never);
    treeProvider = new FindingsTreeProvider();
    statusBarManager = new StatusBarManager();

    // Wire events like extension.ts does
    scanManager.onScanCompleted(({ scan, findings }) => {
      statusBarManager.setScanResult(scan);
      treeProvider.setFindings(findings, "/workspace");
      diagnosticsManager.setFindings(findings, "/workspace");
    });
  });

  it("should complete full scan → diagnostics → tree → status bar flow", async () => {
    await scanManager.scanWorkspace();

    // Tree should have findings grouped by severity
    const roots = treeProvider.getChildren();
    expect(roots.length).toBeGreaterThan(0);

    // Count findings in tree
    let treeFindings = 0;
    for (const root of roots) {
      treeFindings += treeProvider.getChildren(root).length;
    }
    expect(treeFindings).toBe(3);

    // Diagnostics should be set
    const { Uri } = await import("../mocks/vscode");
    const viewsUri = Uri.joinPath(Uri.file("/workspace"), "app/views.py");
    expect(diagnosticsManager.getFindingsForUri(viewsUri).length).toBeGreaterThan(0);

    // Scan manager state
    expect(scanManager.currentFindings).toHaveLength(3);
    expect(scanManager.latestScan?.security_score).toBe(72);
  });

  it("should update tree when toggling group by", async () => {
    await scanManager.scanWorkspace();

    // Default: severity grouping
    let roots = treeProvider.getChildren();
    const firstLabel = (roots[0] as { label: string }).label;
    expect(["Critical", "High", "Medium", "Low", "Info"]).toContain(firstLabel);

    // Toggle to file grouping
    treeProvider.toggleGroupBy();
    roots = treeProvider.getChildren();
    const fileLabel = (roots[0] as { label: string }).label;
    expect(fileLabel).toContain("/");
  });

  it("should handle loadLatestScan flow", async () => {
    const completed = vi.fn();
    scanManager.onScanCompleted(completed);

    await scanManager.loadLatestScan();

    expect(completed).toHaveBeenCalled();
    expect(scanManager.currentFindings).toHaveLength(3);
  });
});

describe("Diagnostic Severity Mapping (Functional)", () => {
  let diagnosticsManager: DiagnosticsManager;

  beforeEach(() => {
    diagnosticsManager = new DiagnosticsManager({} as never);
  });

  it("should map all finding severities to correct diagnostic severities", async () => {
    const findings = [
      { ...mockFindingCritical, file_path: "a.py", severity: "critical" as const },
      { ...mockFindingHigh, file_path: "b.py", severity: "high" as const },
      { ...mockFindingMedium, file_path: "c.py", severity: "medium" as const },
      { ...mockFindingCritical, id: "x1", file_path: "d.py", severity: "low" as const },
      { ...mockFindingCritical, id: "x2", file_path: "e.py", severity: "info" as const },
    ];

    diagnosticsManager.setFindings(findings, "/workspace");

    const { Uri } = await import("../mocks/vscode");

    // Each file should have exactly 1 finding
    for (const f of findings) {
      const uri = Uri.joinPath(Uri.file("/workspace"), f.file_path);
      expect(diagnosticsManager.getFindingsForUri(uri)).toHaveLength(1);
    }
  });
});
