import { describe, it, expect, beforeEach, vi } from "vitest";
import {
  commands,
  window,
  languages,
  clearRegisteredCommands,
  createMockExtensionContext,
} from "../mocks/vscode";
import { mockScanCompleted, mockBountyProfile, paginatedResponse, mockFindingCritical } from "../mocks/fixtures";

// Mock fetch for API calls
const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);

// Mock child_process
vi.mock("child_process", () => ({
  exec: vi.fn(
    (
      _cmd: string,
      _opts: Record<string, unknown>,
      cb: (err: Error | null, stdout: string) => void
    ) => cb(null, "https://github.com/test/repo.git\n")
  ),
}));

describe("Extension Integration", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearRegisteredCommands();
  });

  describe("activate", () => {
    it("should register all expected commands", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();

      activate(context as never);

      const expectedCommands = [
        "securescan.setApiKey",
        "securescan.setServerUrl",
        "securescan.logout",
        "securescan.scanWorkspace",
        "securescan.refreshFindings",
        "securescan.viewFinding",
        "securescan.generateFix",
        "securescan.applyFix",
        "securescan.updateStatus",
        "securescan.openChat",
        "securescan.toggleGroupBy",
      ];

      for (const cmd of expectedCommands) {
        expect(
          commands.registerCommand,
          `Command ${cmd} should be registered`
        ).toHaveBeenCalledWith(cmd, expect.any(Function));
      }
    });

    it("should register a tree view", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();

      activate(context as never);

      expect(window.createTreeView).toHaveBeenCalledWith(
        "securescan.findingsTree",
        expect.objectContaining({ showCollapseAll: true })
      );
    });

    it("should register code action provider", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();

      activate(context as never);

      expect(languages.registerCodeActionsProvider).toHaveBeenCalledWith(
        { scheme: "file" },
        expect.any(Object),
        expect.any(Object)
      );
    });

    it("should create status bar items", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();

      activate(context as never);

      // StatusBarManager creates 2 items
      expect(window.createStatusBarItem).toHaveBeenCalledTimes(2);
    });

    it("should push disposables to context.subscriptions", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();

      activate(context as never);

      // Should have tree view, code action provider, managers, save listener
      expect(context.subscriptions.length).toBeGreaterThanOrEqual(5);
    });
  });

  describe("command execution", () => {
    it("should handle setApiKey command", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();
      activate(context as never);

      vi.mocked(window.showInputBox).mockResolvedValueOnce(
        "sk_integration_test"
      );

      await commands.executeCommand("securescan.setApiKey");

      expect(window.showInputBox).toHaveBeenCalled();
      expect(window.showInformationMessage).toHaveBeenCalledWith(
        "SecureScan: API key saved."
      );
    });

    it("should handle setServerUrl command", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();
      activate(context as never);

      vi.mocked(window.showInputBox).mockResolvedValueOnce(
        "https://my-server.com"
      );

      await commands.executeCommand("securescan.setServerUrl");

      expect(window.showInformationMessage).toHaveBeenCalledWith(
        "SecureScan: Server URL saved."
      );
    });

    it("should handle logout command", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();
      activate(context as never);

      await commands.executeCommand("securescan.logout");

      expect(window.showInformationMessage).toHaveBeenCalledWith(
        "SecureScan: API key removed."
      );
    });

    it("should handle scanWorkspace without auth", async () => {
      const { activate } = await import("../../src/extension");
      const context = createMockExtensionContext();
      activate(context as never);

      // No API key set, fetch will be called and should error
      mockFetch.mockRejectedValueOnce(new Error("No key"));

      await commands.executeCommand("securescan.scanWorkspace");

      expect(window.showErrorMessage).toHaveBeenCalled();
    });
  });

  describe("deactivate", () => {
    it("should export deactivate function", async () => {
      const { deactivate } = await import("../../src/extension");
      expect(deactivate).toBeInstanceOf(Function);
      // Should not throw
      deactivate();
    });
  });
});
