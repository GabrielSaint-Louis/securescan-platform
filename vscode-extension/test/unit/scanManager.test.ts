import { describe, it, expect, beforeEach, vi } from "vitest";
import { ScanManager } from "../../src/scanning/scanManager";
import {
  mockScanCompleted,
  mockScanFailed,
  mockScanPending,
  mockScanScanning,
  mockFindingCritical,
  paginatedResponse,
} from "../mocks/fixtures";

// Mock child_process
vi.mock("child_process", () => ({
  exec: vi.fn(
    (
      _cmd: string,
      _opts: Record<string, unknown>,
      cb: (err: Error | null, stdout: string) => void
    ) => {
      cb(null, "https://github.com/test/repo.git\n");
    }
  ),
}));

describe("ScanManager", () => {
  let manager: ScanManager;
  let mockClient: {
    createScan: ReturnType<typeof vi.fn>;
    getScan: ReturnType<typeof vi.fn>;
    listScans: ReturnType<typeof vi.fn>;
    getFindings: ReturnType<typeof vi.fn>;
  };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();

    mockClient = {
      createScan: vi.fn(),
      getScan: vi.fn(),
      listScans: vi.fn(),
      getFindings: vi.fn(),
    };

    manager = new ScanManager(mockClient as never);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  describe("scanWorkspace", () => {
    it("should create a scan and fire onScanStarted", async () => {
      mockClient.createScan.mockResolvedValue(mockScanPending);
      mockClient.getScan.mockResolvedValue(mockScanCompleted);
      mockClient.getFindings.mockResolvedValue(
        paginatedResponse([mockFindingCritical])
      );

      const started = vi.fn();
      manager.onScanStarted(started);

      await manager.scanWorkspace();

      expect(mockClient.createScan).toHaveBeenCalledWith(
        "https://github.com/test/repo.git"
      );
      expect(started).toHaveBeenCalledWith(mockScanPending.id);
    });

    it("should fire onScanCompleted when scan finishes", async () => {
      mockClient.createScan.mockResolvedValue(mockScanPending);
      mockClient.getScan.mockResolvedValue(mockScanCompleted);
      mockClient.getFindings.mockResolvedValue(
        paginatedResponse([mockFindingCritical])
      );

      const completed = vi.fn();
      manager.onScanCompleted(completed);

      await manager.scanWorkspace();

      expect(completed).toHaveBeenCalledWith({
        scan: mockScanCompleted,
        findings: [mockFindingCritical],
      });
    });

    it("should fire onScanFailed when scan fails", async () => {
      mockClient.createScan.mockResolvedValue(mockScanPending);
      mockClient.getScan.mockResolvedValue(mockScanFailed);

      const failed = vi.fn();
      manager.onScanFailed(failed);

      await manager.scanWorkspace();

      expect(failed).toHaveBeenCalledWith(mockScanFailed);
    });

    it("should poll when scan is in progress", async () => {
      mockClient.createScan.mockResolvedValue(mockScanPending);
      mockClient.getScan
        .mockResolvedValueOnce(mockScanScanning)
        .mockResolvedValueOnce(mockScanCompleted);
      mockClient.getFindings.mockResolvedValue(paginatedResponse([]));

      const progress = vi.fn();
      manager.onScanProgress(progress);

      await manager.scanWorkspace();
      // First poll returns scanning
      expect(progress).toHaveBeenCalledWith(mockScanScanning);

      // Advance timer for next poll
      await vi.advanceTimersByTimeAsync(3000);

      expect(mockClient.getScan).toHaveBeenCalledTimes(2);
    });
  });

  describe("loadLatestScan", () => {
    it("should load the latest completed scan", async () => {
      mockClient.listScans.mockResolvedValue(
        paginatedResponse([mockScanCompleted])
      );
      mockClient.getFindings.mockResolvedValue(
        paginatedResponse([mockFindingCritical])
      );

      const completed = vi.fn();
      manager.onScanCompleted(completed);

      await manager.loadLatestScan();

      expect(completed).toHaveBeenCalled();
      expect(manager.currentFindings).toHaveLength(1);
      expect(manager.latestScan).toEqual(mockScanCompleted);
    });

    it("should not fire event if no completed scan", async () => {
      mockClient.listScans.mockResolvedValue(
        paginatedResponse([mockScanPending])
      );

      const completed = vi.fn();
      manager.onScanCompleted(completed);

      await manager.loadLatestScan();

      expect(completed).not.toHaveBeenCalled();
    });

    it("should silently handle errors", async () => {
      mockClient.listScans.mockRejectedValue(new Error("Network error"));

      // Should not throw
      await manager.loadLatestScan();
      expect(manager.latestScan).toBeNull();
    });
  });

  describe("properties", () => {
    it("should have empty findings initially", () => {
      expect(manager.currentFindings).toEqual([]);
    });

    it("should have null latestScan initially", () => {
      expect(manager.latestScan).toBeNull();
    });
  });
});
