import { describe, it, expect, beforeEach, vi } from "vitest";
import {
  commands,
  window,
  createMockExtensionContext,
  clearRegisteredCommands,
  getRegisteredCommand,
} from "../mocks/vscode";
import {
  mockScanCompleted,
  mockScanPending,
  mockFindingCritical,
  mockFindingHigh,
  mockFindingMedium,
  mockFixResult,
  paginatedResponse,
} from "../mocks/fixtures";

const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);

vi.mock("child_process", () => ({
  exec: vi.fn(
    (
      _cmd: string,
      _opts: Record<string, unknown>,
      cb: (err: Error | null, stdout: string) => void
    ) => cb(null, "https://github.com/test/repo.git\n")
  ),
}));

function mockResponse(data: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: "OK",
    json: () => Promise.resolve(data),
    headers: new Headers(),
  } as Response;
}

async function flushPromises(): Promise<void> {
  await new Promise((r) => setTimeout(r, 100));
}

describe("End-to-End Scenarios", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearRegisteredCommands();
  });

  describe("Full user journey: setup → scan → fix", () => {
    it("should complete the entire workflow", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();

      activate(context as never);
      await flushPromises();

      // Step 1: User sets API key
      vi.mocked(window.showInputBox).mockResolvedValueOnce("sk_e2e_test_key");
      const setApiKeyCmd = getRegisteredCommand("securescan.setApiKey");
      await setApiKeyCmd!();
      expect(window.showInformationMessage).toHaveBeenCalledWith(
        "SecureScan: API key saved."
      );

      // Step 2: User sets server URL
      vi.mocked(window.showInputBox).mockResolvedValueOnce(
        "https://test.securescan.io"
      );
      const setUrlCmd = getRegisteredCommand("securescan.setServerUrl");
      await setUrlCmd!();

      // Step 3: User triggers scan
      const findings = [mockFindingCritical, mockFindingHigh, mockFindingMedium];
      mockFetch
        .mockResolvedValueOnce(mockResponse(mockScanPending))
        .mockResolvedValueOnce(mockResponse(mockScanCompleted))
        .mockResolvedValueOnce(mockResponse(paginatedResponse(findings)));

      const scanCmd = getRegisteredCommand("securescan.scanWorkspace");
      await scanCmd!();
      await flushPromises();

      expect(window.showInformationMessage).toHaveBeenCalledWith(
        expect.stringContaining("Scan complete")
      );

      // Step 4: User generates fix
      mockFetch.mockResolvedValueOnce(mockResponse(mockFixResult));
      const fixCmd = getRegisteredCommand("securescan.generateFix");
      await fixCmd!("f001");
      await flushPromises();

      expect(window.showInformationMessage).toHaveBeenCalledWith(
        expect.stringContaining("AI fix generated")
      );

      // Step 5: User marks finding as false positive
      vi.mocked(window.showQuickPick).mockResolvedValueOnce({
        label: "False Positive",
        value: "false_positive",
      } as never);

      mockFetch.mockResolvedValueOnce(
        mockResponse({ ...mockFindingHigh, status: "false_positive" })
      );

      const statusCmd = getRegisteredCommand("securescan.updateStatus");
      await statusCmd!("f002");
      await flushPromises();

      expect(window.showInformationMessage).toHaveBeenCalledWith(
        expect.stringContaining("false positive")
      );
    });
  });

  describe("Error recovery scenario", () => {
    it("should handle network errors gracefully", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();
      activate(context as never);
      await flushPromises();

      // Set API key
      vi.mocked(window.showInputBox).mockResolvedValueOnce("sk_error_test");
      const setKeyCmd = getRegisteredCommand("securescan.setApiKey");
      await setKeyCmd!();

      // Scan with network error on createScan
      mockFetch.mockRejectedValueOnce(new Error("Network unreachable"));

      const scanCmd = getRegisteredCommand("securescan.scanWorkspace");
      await scanCmd!();
      await flushPromises();

      expect(window.showErrorMessage).toHaveBeenCalledWith(
        expect.stringContaining("Network unreachable")
      );
    });

    it("should handle rate limiting gracefully", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();
      activate(context as never);
      await flushPromises();

      vi.mocked(window.showInputBox).mockResolvedValueOnce("sk_rate_test");
      const setKeyCmd = getRegisteredCommand("securescan.setApiKey");
      await setKeyCmd!();

      // Generate fix hits rate limit
      mockFetch.mockResolvedValueOnce(mockResponse({}, 429));

      const fixCmd = getRegisteredCommand("securescan.generateFix");
      await fixCmd!("f001");
      await flushPromises();

      expect(window.showWarningMessage).toHaveBeenCalledWith(
        expect.stringContaining("Rate limit")
      );
    });
  });

  describe("Multi-scan scenario", () => {
    it("should handle consecutive scans correctly", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();
      activate(context as never);
      await flushPromises();

      vi.mocked(window.showInputBox).mockResolvedValueOnce("sk_multi_test");
      const setKeyCmd = getRegisteredCommand("securescan.setApiKey");
      await setKeyCmd!();

      // First scan
      mockFetch
        .mockResolvedValueOnce(mockResponse(mockScanPending))
        .mockResolvedValueOnce(mockResponse(mockScanCompleted))
        .mockResolvedValueOnce(
          mockResponse(paginatedResponse([mockFindingCritical, mockFindingHigh, mockFindingMedium]))
        );

      const scanCmd = getRegisteredCommand("securescan.scanWorkspace");
      await scanCmd!();
      await flushPromises();

      expect(window.showInformationMessage).toHaveBeenCalledWith(
        expect.stringContaining("5 findings")
      );

      // Second scan — clean
      const cleanScan = {
        ...mockScanCompleted,
        total_findings: 0,
        critical_count: 0,
        high_count: 0,
        medium_count: 0,
        low_count: 0,
        security_score: 100,
      };
      mockFetch
        .mockResolvedValueOnce(mockResponse(mockScanPending))
        .mockResolvedValueOnce(mockResponse(cleanScan))
        .mockResolvedValueOnce(mockResponse(paginatedResponse([])));

      await scanCmd!();
      await flushPromises();

      expect(window.showInformationMessage).toHaveBeenCalledWith(
        expect.stringContaining("0 findings")
      );
    });
  });
});
