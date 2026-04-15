import * as vscode from "vscode";
import type { Finding } from "../api/types";

type GroupBy = "severity" | "file";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
const SEVERITY_ICONS: Record<string, vscode.ThemeIcon> = {
  critical: new vscode.ThemeIcon("error", new vscode.ThemeColor("errorForeground")),
  high: new vscode.ThemeIcon("warning", new vscode.ThemeColor("editorWarning.foreground")),
  medium: new vscode.ThemeIcon("warning", new vscode.ThemeColor("editorWarning.foreground")),
  low: new vscode.ThemeIcon("info", new vscode.ThemeColor("editorInfo.foreground")),
  info: new vscode.ThemeIcon("info"),
};

type TreeItem = GroupItem | FindingItem;

class GroupItem extends vscode.TreeItem {
  constructor(
    public readonly label: string,
    public readonly children: FindingItem[],
    public readonly icon?: vscode.ThemeIcon
  ) {
    super(label, vscode.TreeItemCollapsibleState.Expanded);
    this.description = `${children.length}`;
    if (icon) this.iconPath = icon;
  }
}

class FindingItem extends vscode.TreeItem {
  constructor(public readonly finding: Finding, workspaceRoot: string) {
    super(finding.title, vscode.TreeItemCollapsibleState.None);
    this.description = `${finding.file_path}:${finding.line_start ?? "?"}`;
    this.tooltip = `[${finding.severity.toUpperCase()}] ${finding.title}\n${finding.description?.slice(0, 200) ?? ""}`;
    this.iconPath = SEVERITY_ICONS[finding.severity] ?? new vscode.ThemeIcon("circle-outline");
    this.contextValue = "finding";

    if (finding.file_path && finding.line_start) {
      const fileUri = vscode.Uri.joinPath(
        vscode.Uri.file(workspaceRoot),
        finding.file_path
      );
      this.command = {
        command: "vscode.open",
        title: "Open File",
        arguments: [
          fileUri,
          {
            selection: new vscode.Range(
              finding.line_start - 1,
              0,
              finding.line_start - 1,
              0
            ),
          },
        ],
      };
    }
  }
}

export class FindingsTreeProvider
  implements vscode.TreeDataProvider<TreeItem>
{
  private findings: Finding[] = [];
  private workspaceRoot = "";
  private groupBy: GroupBy = "severity";

  private _onDidChange = new vscode.EventEmitter<TreeItem | undefined>();
  readonly onDidChangeTreeData = this._onDidChange.event;

  setFindings(findings: Finding[], workspaceRoot: string): void {
    this.findings = findings.filter((f) => f.status !== "fixed");
    this.workspaceRoot = workspaceRoot;
    this._onDidChange.fire(undefined);
  }

  toggleGroupBy(): void {
    this.groupBy = this.groupBy === "severity" ? "file" : "severity";
    this._onDidChange.fire(undefined);
  }

  getTreeItem(element: TreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: TreeItem): TreeItem[] {
    if (!element) {
      return this.getRootItems();
    }
    if (element instanceof GroupItem) {
      return element.children;
    }
    return [];
  }

  private getRootItems(): TreeItem[] {
    if (this.findings.length === 0) {
      return [];
    }

    if (this.groupBy === "severity") {
      return this.groupBySeverity();
    }
    return this.groupByFile();
  }

  private groupBySeverity(): GroupItem[] {
    const groups = new Map<string, FindingItem[]>();
    for (const f of this.findings) {
      if (!groups.has(f.severity)) groups.set(f.severity, []);
      groups.get(f.severity)!.push(new FindingItem(f, this.workspaceRoot));
    }
    return SEVERITY_ORDER.filter((s) => groups.has(s)).map(
      (s) =>
        new GroupItem(
          s.charAt(0).toUpperCase() + s.slice(1),
          groups.get(s)!,
          SEVERITY_ICONS[s]
        )
    );
  }

  private groupByFile(): GroupItem[] {
    const groups = new Map<string, FindingItem[]>();
    for (const f of this.findings) {
      const key = f.file_path || "Unknown";
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key)!.push(new FindingItem(f, this.workspaceRoot));
    }
    return Array.from(groups.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(
        ([path, items]) =>
          new GroupItem(path, items, new vscode.ThemeIcon("file"))
      );
  }

  dispose(): void {
    this._onDidChange.dispose();
  }
}
