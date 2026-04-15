import { describe, it, expect, beforeEach, vi } from "vitest";
import { DiagnosticsManager, SecureScanCodeActionProvider } from "../../src/scanning/diagnosticsManager";
import {
  allMockFindings,
  mockFindingCritical,
  mockFindingHigh,
  mockFindingMedium,
  mockFindingLow,
} from "../mocks/fixtures";
import {
  DiagnosticSeverity,
  Uri,
  Range,
  Diagnostic,
  CodeActionKind,
} from "../mocks/vscode";

describe("DiagnosticsManager", () => {
  let manager: DiagnosticsManager;
  const mockClient = {} as never;

  beforeEach(() => {
    manager = new DiagnosticsManager(mockClient);
  });

  describe("setFindings", () => {
    it("should create diagnostics for open findings", () => {
      manager.setFindings(allMockFindings, "/workspace");
      // mockFindingFixed has status "fixed" so should be excluded
      // We check via getFindingsForUri
      const viewsUri = Uri.joinPath(Uri.file("/workspace"), "app/views.py");
      const findings = manager.getFindingsForUri(viewsUri);
      // Should include critical (open) and low (open) from app/views.py but NOT the fixed one
      expect(findings.length).toBe(2);
    });

    it("should exclude findings with status fixed", () => {
      manager.setFindings(allMockFindings, "/workspace");
      // Total open findings: critical, high, medium, low = 4 (across 3 files)
      const allUris = [
        Uri.joinPath(Uri.file("/workspace"), "app/views.py"),
        Uri.joinPath(Uri.file("/workspace"), "app/auth.py"),
        Uri.joinPath(Uri.file("/workspace"), "src/utils.js"),
      ];
      let total = 0;
      for (const uri of allUris) {
        total += manager.getFindingsForUri(uri).length;
      }
      expect(total).toBe(4);
    });

    it("should clear previous diagnostics when called again", () => {
      manager.setFindings([mockFindingCritical], "/workspace");
      manager.setFindings([], "/workspace");
      const uri = Uri.joinPath(Uri.file("/workspace"), "app/views.py");
      expect(manager.getFindingsForUri(uri)).toHaveLength(0);
    });
  });

  describe("getFindingsForUri", () => {
    it("should return empty array for unknown URI", () => {
      manager.setFindings(allMockFindings, "/workspace");
      const uri = Uri.file("/workspace/nonexistent.py");
      expect(manager.getFindingsForUri(uri)).toHaveLength(0);
    });
  });

  describe("clear", () => {
    it("should remove all diagnostics", () => {
      manager.setFindings(allMockFindings, "/workspace");
      manager.clear();
      const uri = Uri.joinPath(Uri.file("/workspace"), "app/views.py");
      expect(manager.getFindingsForUri(uri)).toHaveLength(0);
    });
  });
});

describe("SecureScanCodeActionProvider", () => {
  const provider = new SecureScanCodeActionProvider();

  it("should provide QuickFix code action kind", () => {
    expect(SecureScanCodeActionProvider.providedCodeActionKinds).toContainEqual(
      CodeActionKind.QuickFix
    );
  });

  it("should generate 3 actions per SecureScan diagnostic", () => {
    const diag = new Diagnostic(
      new Range(0, 0, 0, 10),
      "SQL Injection",
      DiagnosticSeverity.Error
    );
    diag.source = "SecureScan";
    (diag as unknown as Record<string, string>)._findingId = "f001";

    const actions = provider.provideCodeActions(
      {} as never,
      new Range(0, 0, 0, 10),
      { diagnostics: [diag], triggerKind: 1, only: undefined } as never
    );

    expect(actions).toHaveLength(3);
    expect(actions[0].title).toContain("Generate AI Fix");
    expect(actions[1].title).toContain("False Positive");
    expect(actions[2].title).toContain("View Finding");
  });

  it("should skip non-SecureScan diagnostics", () => {
    const diag = new Diagnostic(
      new Range(0, 0, 0, 10),
      "Other issue"
    );
    diag.source = "ESLint";

    const actions = provider.provideCodeActions(
      {} as never,
      new Range(0, 0, 0, 10),
      { diagnostics: [diag], triggerKind: 1, only: undefined } as never
    );

    expect(actions).toHaveLength(0);
  });

  it("should set isPreferred on the fix action", () => {
    const diag = new Diagnostic(
      new Range(0, 0, 0, 10),
      "Issue",
      DiagnosticSeverity.Error
    );
    diag.source = "SecureScan";
    (diag as unknown as Record<string, string>)._findingId = "f001";

    const actions = provider.provideCodeActions(
      {} as never,
      new Range(0, 0, 0, 10),
      { diagnostics: [diag], triggerKind: 1, only: undefined } as never
    );

    expect(actions[0].isPreferred).toBe(true);
    expect(actions[1].isPreferred).toBeUndefined();
  });
});
