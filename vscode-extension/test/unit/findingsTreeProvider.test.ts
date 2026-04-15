import { describe, it, expect, beforeEach } from "vitest";
import { FindingsTreeProvider } from "../../src/views/findingsTreeProvider";
import {
  allMockFindings,
  mockFindingCritical,
  mockFindingHigh,
  mockFindingMedium,
  mockFindingLow,
} from "../mocks/fixtures";
import { TreeItemCollapsibleState } from "../mocks/vscode";

describe("FindingsTreeProvider", () => {
  let provider: FindingsTreeProvider;
  const workspaceRoot = "/workspace";

  beforeEach(() => {
    provider = new FindingsTreeProvider();
  });

  describe("setFindings", () => {
    it("should filter out fixed findings", () => {
      provider.setFindings(allMockFindings, workspaceRoot);
      const roots = provider.getChildren();
      // Count total children across all groups
      let totalFindings = 0;
      for (const root of roots) {
        totalFindings += provider.getChildren(root).length;
      }
      // allMockFindings has 5, but one is fixed → 4
      expect(totalFindings).toBe(4);
    });

    it("should fire onDidChangeTreeData", () => {
      let fired = false;
      provider.onDidChangeTreeData(() => {
        fired = true;
      });
      provider.setFindings([], workspaceRoot);
      expect(fired).toBe(true);
    });
  });

  describe("grouping by severity (default)", () => {
    beforeEach(() => {
      provider.setFindings(
        [mockFindingCritical, mockFindingHigh, mockFindingMedium, mockFindingLow],
        workspaceRoot
      );
    });

    it("should create root groups for each severity", () => {
      const roots = provider.getChildren();
      expect(roots.length).toBe(4); // critical, high, medium, low
    });

    it("should order groups by severity (critical first)", () => {
      const roots = provider.getChildren();
      const labels = roots.map((r) => (r as { label: string }).label);
      expect(labels).toEqual(["Critical", "High", "Medium", "Low"]);
    });

    it("should show count in description", () => {
      const roots = provider.getChildren();
      expect(roots[0].description).toBe("1"); // 1 critical
    });

    it("should set groups as expanded", () => {
      const roots = provider.getChildren();
      expect(roots[0].collapsibleState).toBe(
        TreeItemCollapsibleState.Expanded
      );
    });

    it("should set finding items as non-collapsible", () => {
      const roots = provider.getChildren();
      const children = provider.getChildren(roots[0]);
      expect(children[0].collapsibleState).toBe(
        TreeItemCollapsibleState.None
      );
    });
  });

  describe("grouping by file", () => {
    beforeEach(() => {
      provider.setFindings(
        [mockFindingCritical, mockFindingHigh, mockFindingMedium, mockFindingLow],
        workspaceRoot
      );
      provider.toggleGroupBy();
    });

    it("should group by file path", () => {
      const roots = provider.getChildren();
      const labels = roots.map((r) => (r as { label: string }).label);
      // app/auth.py, app/views.py, src/utils.js — sorted alphabetically
      expect(labels).toEqual(["app/auth.py", "app/views.py", "src/utils.js"]);
    });

    it("should put correct findings under each file", () => {
      const roots = provider.getChildren();
      // app/views.py has critical + low
      const viewsGroup = roots.find(
        (r) => (r as { label: string }).label === "app/views.py"
      )!;
      expect(provider.getChildren(viewsGroup)).toHaveLength(2);
    });
  });

  describe("toggleGroupBy", () => {
    it("should switch between severity and file grouping", () => {
      provider.setFindings(
        [mockFindingCritical, mockFindingHigh],
        workspaceRoot
      );

      // Default: severity
      let roots = provider.getChildren();
      expect((roots[0] as { label: string }).label).toBe("Critical");

      // Toggle to file
      provider.toggleGroupBy();
      roots = provider.getChildren();
      expect((roots[0] as { label: string }).label).toMatch(/app\//);

      // Toggle back to severity
      provider.toggleGroupBy();
      roots = provider.getChildren();
      expect((roots[0] as { label: string }).label).toBe("Critical");
    });
  });

  describe("empty state", () => {
    it("should return empty array when no findings", () => {
      provider.setFindings([], workspaceRoot);
      expect(provider.getChildren()).toHaveLength(0);
    });
  });

  describe("getTreeItem", () => {
    it("should return the element itself", () => {
      provider.setFindings([mockFindingCritical], workspaceRoot);
      const roots = provider.getChildren();
      expect(provider.getTreeItem(roots[0])).toBe(roots[0]);
    });
  });

  describe("finding items", () => {
    it("should have contextValue 'finding'", () => {
      provider.setFindings([mockFindingCritical], workspaceRoot);
      const roots = provider.getChildren();
      const children = provider.getChildren(roots[0]);
      expect(children[0].contextValue).toBe("finding");
    });

    it("should have a command to open the file", () => {
      provider.setFindings([mockFindingCritical], workspaceRoot);
      const roots = provider.getChildren();
      const children = provider.getChildren(roots[0]);
      expect(children[0].command).toBeDefined();
      expect(children[0].command!.command).toBe("vscode.open");
    });

    it("should show file:line in description", () => {
      provider.setFindings([mockFindingCritical], workspaceRoot);
      const roots = provider.getChildren();
      const children = provider.getChildren(roots[0]);
      expect(children[0].description).toContain("app/views.py:42");
    });
  });
});
