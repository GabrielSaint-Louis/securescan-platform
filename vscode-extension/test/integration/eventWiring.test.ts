import { describe, it, expect, beforeEach, vi } from "vitest";
import { ScanManager } from "../../src/scanning/scanManager";
import { DiagnosticsManager } from "../../src/scanning/diagnosticsManager";
import { FindingsTreeProvider } from "../../src/views/findingsTreeProvider";
import { StatusBarManager } from "../../src/views/statusBarManager";
import {
  mockScanCompleted,
  mockScanFailed,
  mockScanPending,
  mockFindingCritical,
  mockFindingHigh,
  paginatedResponse,
} from "../mocks/fixtures";
import { window } from "../mocks/vscode";

vi.mock("child_process", () => ({
  exec: vi.fn(
    (
      _cmd: string,
      _opts: Record<string, unknown>,
      cb: (err: Error | null, stdout: string) => void
    ) => cb(null, "https://github.com/test/repo.git\n")
  ),
}));

describe("Event Wiring Integration", () => {
  let scanManager: ScanManager;
  let diagnosticsManager: DiagnosticsManager;
  let treeProvider: FindingsTreeProvider;
  let statusBarManager: StatusBarManager;
  let mockClient: Record<string, ReturnType<typeof vi.fn>>;

  const findings = [mockFindingCritical, mockFindingHigh];

  beforeEach(() => {
    vi.clearAllMocks();

    mockClient = {
      createScan: vi.fn().mockResolvedValue(mockScanPending),
      getScan: vi.fn(),
      getFindings: vi.fn().mockResolvedValue(paginatedResponse(findings)),
      listScans: vi.fn().mockResolvedValue(paginatedResponse([mockScanCompleted])),
    };

    scanManager = new ScanManager(mockClient as never);
    diagnosticsManager = new DiagnosticsManager(mockClient as never);
    treeProvider = new FindingsTreeProvider();
    statusBarManager = new StatusBarManager();

    // Wire events exactly like extension.ts
    scanManager.onScanProgress((scan) => {
      statusBarManager.setScanning(scan.status);
    });

    scanManager.onScanCompleted(({ scan, findings }) => {
      statusBarManager.setScanResult(scan);
      treeProvider.setFindings(findings, "/workspace");
      diagnosticsManager.setFindings(findings, "/workspace");
    });

    scanManager.onScanFailed(() => {
      statusBarManager.setIdle();
    });
  });

  it("should propagate scan completion to all components", async () => {
    mockClient.getScan.mockResolvedValue(mockScanCompleted);

    await scanManager.scanWorkspace();

    // Tree provider should have findings
    const roots = treeProvider.getChildren();
    expect(roots.length).toBeGreaterThan(0);

    // Diagnostics should be populated
    const { Uri } = await import("../mocks/vscode");
    const uri = Uri.joinPath(Uri.file("/workspace"), "app/views.py");
    expect(diagnosticsManager.getFindingsForUri(uri).length).toBeGreaterThan(0);

    // Status bar should show score
    const scoreItem = vi.mocked(window.createStatusBarItem).mock.results[0].value;
    expect(scoreItem.text).toContain("72/100");
  });

  it("should reset status bar on scan failure", async () => {
    mockClient.getScan.mockResolvedValue(mockScanFailed);

    await scanManager.scanWorkspace();

    const scoreItem = vi.mocked(window.createStatusBarItem).mock.results[0].value;
    expect(scoreItem.text).toContain("SecureScan");
  });

  it("should handle multiple sequential scans", async () => {
    // First scan
    mockClient.getScan.mockResolvedValueOnce(mockScanCompleted);
    await scanManager.scanWorkspace();

    let roots = treeProvider.getChildren();
    expect(roots.length).toBeGreaterThan(0);

    // Second scan with different results
    mockClient.createScan.mockResolvedValue(mockScanPending);
    mockClient.getScan.mockResolvedValueOnce({
      ...mockScanCompleted,
      total_findings: 0,
      critical_count: 0,
      high_count: 0,
      security_score: 100,
    });
    mockClient.getFindings.mockResolvedValueOnce(paginatedResponse([]));

    await scanManager.scanWorkspace();

    roots = treeProvider.getChildren();
    expect(roots).toHaveLength(0);
  });

  it("should update findings in diagnostics manager after scan", async () => {
    mockClient.getScan.mockResolvedValue(mockScanCompleted);

    await scanManager.scanWorkspace();

    const { Uri } = await import("../mocks/vscode");

    // Check both files have diagnostics
    const viewsFindings = diagnosticsManager.getFindingsForUri(
      Uri.joinPath(Uri.file("/workspace"), "app/views.py")
    );
    const authFindings = diagnosticsManager.getFindingsForUri(
      Uri.joinPath(Uri.file("/workspace"), "app/auth.py")
    );

    expect(viewsFindings).toHaveLength(1); // critical
    expect(authFindings).toHaveLength(1); // high
  });
});
