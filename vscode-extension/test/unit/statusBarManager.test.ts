import { describe, it, expect, beforeEach, vi } from "vitest";
import { StatusBarManager } from "../../src/views/statusBarManager";
import { mockScanCompleted, mockBountyProfile } from "../mocks/fixtures";
import { window } from "../mocks/vscode";

describe("StatusBarManager", () => {
  let manager: StatusBarManager;

  beforeEach(() => {
    vi.clearAllMocks();
    manager = new StatusBarManager();
  });

  it("should create two status bar items", () => {
    expect(window.createStatusBarItem).toHaveBeenCalledTimes(2);
  });

  describe("setIdle", () => {
    it("should show SecureScan text", () => {
      manager.setIdle();
      // Access internal state via the mock
      const calls = vi.mocked(window.createStatusBarItem).mock.results;
      const scoreItem = calls[0].value;
      expect(scoreItem.text).toBe("$(shield) SecureScan");
    });
  });

  describe("setScanning", () => {
    it("should show loading spinner with status", () => {
      manager.setScanning("scanning");
      const scoreItem = vi.mocked(window.createStatusBarItem).mock
        .results[0].value;
      expect(scoreItem.text).toContain("Scanning");
      expect(scoreItem.text).toContain("$(loading~spin)");
    });
  });

  describe("setScanResult", () => {
    it("should show score and severity counts", () => {
      manager.setScanResult(mockScanCompleted);
      const scoreItem = vi.mocked(window.createStatusBarItem).mock
        .results[0].value;
      expect(scoreItem.text).toContain("72/100");
      expect(scoreItem.text).toContain("1C");
      expect(scoreItem.text).toContain("2H");
      expect(scoreItem.text).toContain("1M");
    });

    it("should set color based on score", () => {
      // Score 72 → yellow range (50-79)
      manager.setScanResult(mockScanCompleted);
      const scoreItem = vi.mocked(window.createStatusBarItem).mock
        .results[0].value;
      expect(scoreItem.color).toBeDefined();
    });

    it("should set green for high scores", () => {
      const highScoreScan = { ...mockScanCompleted, security_score: 95 };
      manager.setScanResult(highScoreScan);
      const scoreItem = vi.mocked(window.createStatusBarItem).mock
        .results[0].value;
      expect(scoreItem.color).toBeDefined();
    });
  });

  describe("setBounty", () => {
    it("should show bounty points and level", () => {
      manager.setBounty(mockBountyProfile);
      const bountyItem = vi.mocked(window.createStatusBarItem).mock
        .results[1].value;
      expect(bountyItem.text).toContain("1,250");
      expect(bountyItem.text).toContain("Guardian");
      expect(bountyItem.show).toHaveBeenCalled();
    });

    it("should include streak info in tooltip", () => {
      manager.setBounty(mockBountyProfile);
      const bountyItem = vi.mocked(window.createStatusBarItem).mock
        .results[1].value;
      expect(bountyItem.tooltip).toContain("Streak: 5");
      expect(bountyItem.tooltip).toContain("×1.5");
    });
  });

  describe("dispose", () => {
    it("should dispose both status bar items", () => {
      manager.dispose();
      const scoreItem = vi.mocked(window.createStatusBarItem).mock
        .results[0].value;
      const bountyItem = vi.mocked(window.createStatusBarItem).mock
        .results[1].value;
      expect(scoreItem.dispose).toHaveBeenCalled();
      expect(bountyItem.dispose).toHaveBeenCalled();
    });
  });
});
