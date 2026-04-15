import * as vscode from "vscode";
import { ApiClient } from "../api/client";
import type { Finding } from "../api/types";

export class FindingDetailPanel {
  private static panels = new Map<string, FindingDetailPanel>();
  private panel: vscode.WebviewPanel;
  private finding: Finding | null = null;

  static show(
    findingId: string,
    client: ApiClient,
    extensionUri: vscode.Uri,
    cachedFinding?: Finding
  ): void {
    const existing = FindingDetailPanel.panels.get(findingId);
    if (existing) {
      existing.panel.reveal();
      if (cachedFinding) {
        existing.finding = cachedFinding;
        existing.render();
      }
      return;
    }
    new FindingDetailPanel(findingId, client, extensionUri, cachedFinding);
  }

  private constructor(
    private findingId: string,
    private client: ApiClient,
    extensionUri: vscode.Uri,
    cachedFinding?: Finding
  ) {
    this.panel = vscode.window.createWebviewPanel(
      "securescan.findingDetail",
      "Finding Detail",
      vscode.ViewColumn.Beside,
      { enableScripts: true, retainContextWhenHidden: true }
    );

    FindingDetailPanel.panels.set(findingId, this);
    this.panel.onDidDispose(() => {
      FindingDetailPanel.panels.delete(findingId);
    });

    this.panel.webview.onDidReceiveMessage(async (msg) => {
      switch (msg.command) {
        case "generateFix":
          vscode.commands.executeCommand(
            "securescan.generateFix",
            this.findingId
          );
          setTimeout(() => this.load(), 3000);
          break;
        case "applyFix":
          vscode.commands.executeCommand(
            "securescan.applyFix",
            this.findingId
          );
          break;
        case "updateStatus":
          vscode.commands.executeCommand(
            "securescan.updateStatus",
            this.findingId,
            msg.status
          );
          break;
        case "openChat":
          vscode.commands.executeCommand(
            "securescan.openChat",
            this.findingId
          );
          break;
      }
    });

    // Use cached finding immediately, then try to refresh from API
    if (cachedFinding) {
      this.finding = cachedFinding;
      this.render();
      // Try to refresh in background (non-blocking)
      this.load();
    } else {
      this.load();
    }
  }

  private render(): void {
    if (!this.finding) return;
    this.panel.title = `[${this.finding.severity.toUpperCase()}] ${this.finding.title}`;
    this.panel.webview.html = this.getHtml(this.finding);
  }

  private async load(): Promise<void> {
    try {
      this.finding = await this.client.getFinding(this.findingId);
      this.render();
    } catch {
      // If we already have a cached finding displayed, keep it
      if (!this.finding) {
        this.panel.webview.html = `<!DOCTYPE html>
<html><head><meta charset="UTF-8"><style>
  body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); background: var(--vscode-editor-background); padding: 24px; }
  .err { padding: 16px; border: 1px solid var(--vscode-inputValidation-errorBorder); border-radius: 6px; background: var(--vscode-inputValidation-errorBackground); }
</style></head><body>
  <div class="err">
    <strong>Could not load finding from API</strong>
    <p>The finding may belong to another user or the server is unreachable.</p>
  </div>
</body></html>`;
      }
    }
  }

  private getHtml(f: Finding): string {
    const severityColors: Record<string, string> = {
      critical: "#ef4444",
      high: "#f97316",
      medium: "#eab308",
      low: "#3b82f6",
      info: "#6b7280",
    };
    const color = severityColors[f.severity] ?? "#6b7280";

    const fixSection = f.has_fix
      ? `
        <div class="section">
          <h3>AI Fix</h3>
          <div class="diff">
            <div class="diff-panel">
              <h4>Original</h4>
              <pre>${escapeHtml(f.code_snippet || "N/A")}</pre>
            </div>
            <div class="diff-panel">
              <h4>Fixed</h4>
              <pre>${escapeHtml(f.fixed_code || "N/A")}</pre>
            </div>
          </div>
          <p class="explanation">${escapeHtml(f.fix_explanation || "")}</p>
          <button onclick="send('applyFix')">Apply Fix & Create PR</button>
        </div>`
      : `
        <div class="section">
          <button onclick="send('generateFix')">Generate AI Fix</button>
        </div>`;

    return `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
  body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); background: var(--vscode-editor-background); padding: 16px; line-height: 1.5; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 4px; color: #fff; font-weight: bold; font-size: 12px; background: ${color}; }
  h2 { margin: 8px 0; }
  .meta { color: var(--vscode-descriptionForeground); font-size: 13px; margin-bottom: 16px; }
  .section { margin: 16px 0; padding: 12px; border: 1px solid var(--vscode-widget-border); border-radius: 6px; }
  h3 { margin: 0 0 8px; }
  pre { background: var(--vscode-textCodeBlock-background); padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 13px; white-space: pre-wrap; word-break: break-all; }
  .diff { display: flex; gap: 12px; }
  .diff-panel { flex: 1; min-width: 0; }
  .diff-panel h4 { margin: 0 0 4px; font-size: 12px; color: var(--vscode-descriptionForeground); }
  .explanation { font-style: italic; color: var(--vscode-descriptionForeground); margin-top: 8px; }
  button { background: var(--vscode-button-background); color: var(--vscode-button-foreground); border: none; padding: 6px 14px; border-radius: 4px; cursor: pointer; font-size: 13px; margin-right: 6px; margin-top: 8px; }
  button:hover { background: var(--vscode-button-hoverBackground); }
  .status-bar { margin-top: 16px; display: flex; gap: 6px; flex-wrap: wrap; }
  .status-btn { font-size: 12px; padding: 4px 10px; }
</style>
</head>
<body>
  <span class="badge">${f.severity.toUpperCase()}</span>
  <h2>${escapeHtml(f.title)}</h2>
  <div class="meta">
    ${f.owasp_category} · ${f.tool} · ${f.rule_id}<br>
    ${escapeHtml(f.file_path)}:${f.line_start ?? "?"} — Status: <strong>${f.status}</strong>
  </div>

  <div class="section">
    <h3>Description</h3>
    <p>${escapeHtml(f.description || "No description.")}</p>
  </div>

  ${f.owasp_recommendation ? `
  <div class="section">
    <h3>OWASP Recommendation</h3>
    <p>${escapeHtml(f.owasp_recommendation)}</p>
  </div>` : ""}

  <div class="section">
    <h3>Vulnerable Code</h3>
    <pre>${escapeHtml(f.code_snippet || "N/A")}</pre>
  </div>

  ${fixSection}

  <div class="status-bar">
    <button class="status-btn" onclick="send('updateStatus', 'open')">Open</button>
    <button class="status-btn" onclick="send('updateStatus', 'false_positive')">False Positive</button>
    <button class="status-btn" onclick="send('updateStatus', 'accepted_risk')">Accepted Risk</button>
    <button class="status-btn" onclick="send('updateStatus', 'fixed')">Fixed</button>
  </div>

  <div style="margin-top: 16px;">
    <button onclick="send('openChat')">Ask AI about this finding</button>
  </div>

  <script>
    const vscode = acquireVsCodeApi();
    function send(command, status) {
      vscode.postMessage({ command, status });
    }
  </script>
</body>
</html>`;
  }
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
