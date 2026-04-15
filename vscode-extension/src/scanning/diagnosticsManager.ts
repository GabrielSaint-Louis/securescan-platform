import * as vscode from "vscode";
import { ApiClient, ApiError } from "../api/client";
import type { Finding } from "../api/types";

const SEVERITY_MAP: Record<string, vscode.DiagnosticSeverity> = {
  critical: vscode.DiagnosticSeverity.Error,
  high: vscode.DiagnosticSeverity.Error,
  medium: vscode.DiagnosticSeverity.Warning,
  low: vscode.DiagnosticSeverity.Information,
  info: vscode.DiagnosticSeverity.Information,
};

export class DiagnosticsManager {
  private collection: vscode.DiagnosticCollection;
  private findingsByUri = new Map<string, Finding[]>();

  constructor(private client: ApiClient) {
    this.collection =
      vscode.languages.createDiagnosticCollection("securescan");
  }

  setFindings(findings: Finding[], workspaceRoot: string): void {
    this.collection.clear();
    this.findingsByUri.clear();

    const diagMap = new Map<string, vscode.Diagnostic[]>();

    for (const finding of findings) {
      if (!finding.file_path || finding.status === "fixed") continue;

      const absPath = vscode.Uri.joinPath(
        vscode.Uri.file(workspaceRoot),
        finding.file_path
      ).fsPath;
      const uri = vscode.Uri.file(absPath);
      const uriStr = uri.toString();

      const lineStart = Math.max((finding.line_start ?? 1) - 1, 0);
      const lineEnd = Math.max((finding.line_end ?? finding.line_start ?? 1) - 1, 0);

      const range = new vscode.Range(lineStart, 0, lineEnd, Number.MAX_SAFE_INTEGER);

      const diag = new vscode.Diagnostic(
        range,
        finding.title,
        SEVERITY_MAP[finding.severity] ?? vscode.DiagnosticSeverity.Information
      );
      diag.source = "SecureScan";
      diag.code = finding.rule_id;

      if (finding.owasp_category) {
        diag.relatedInformation = [
          new vscode.DiagnosticRelatedInformation(
            new vscode.Location(uri, range),
            `OWASP: ${finding.owasp_category} | Tool: ${finding.tool}`
          ),
        ];
      }

      // Store finding id in diagnostic for code actions
      (diag as unknown as Record<string, string>)._findingId = finding.id;

      if (!diagMap.has(uriStr)) diagMap.set(uriStr, []);
      diagMap.get(uriStr)!.push(diag);

      if (!this.findingsByUri.has(uriStr)) this.findingsByUri.set(uriStr, []);
      this.findingsByUri.get(uriStr)!.push(finding);
    }

    for (const [uriStr, diags] of diagMap) {
      this.collection.set(vscode.Uri.parse(uriStr), diags);
    }
  }

  clear(): void {
    this.collection.clear();
    this.findingsByUri.clear();
  }

  getFindingsForUri(uri: vscode.Uri): Finding[] {
    return this.findingsByUri.get(uri.toString()) ?? [];
  }

  dispose(): void {
    this.collection.dispose();
  }
}

export class SecureScanCodeActionProvider implements vscode.CodeActionProvider {
  static readonly providedCodeActionKinds = [
    vscode.CodeActionKind.QuickFix,
  ];

  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const actions: vscode.CodeAction[] = [];

    for (const diag of context.diagnostics) {
      if (diag.source !== "SecureScan") continue;

      const findingId = (diag as unknown as Record<string, string>)._findingId;
      if (!findingId) continue;

      const fixAction = new vscode.CodeAction(
        "🔧 Generate AI Fix (SecureScan)",
        vscode.CodeActionKind.QuickFix
      );
      fixAction.command = {
        command: "securescan.generateFix",
        title: "Generate AI Fix",
        arguments: [findingId],
      };
      fixAction.diagnostics = [diag];
      fixAction.isPreferred = true;
      actions.push(fixAction);

      const fpAction = new vscode.CodeAction(
        "Mark as False Positive (SecureScan)",
        vscode.CodeActionKind.QuickFix
      );
      fpAction.command = {
        command: "securescan.updateStatus",
        title: "Mark as False Positive",
        arguments: [findingId, "false_positive"],
      };
      fpAction.diagnostics = [diag];
      actions.push(fpAction);

      const detailAction = new vscode.CodeAction(
        "🔍 View Finding Details (SecureScan)",
        vscode.CodeActionKind.QuickFix
      );
      detailAction.command = {
        command: "securescan.viewFinding",
        title: "View Finding Details",
        arguments: [findingId],
      };
      detailAction.diagnostics = [diag];
      actions.push(detailAction);
    }

    return actions;
  }
}
