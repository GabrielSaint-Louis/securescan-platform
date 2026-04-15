import * as vscode from "vscode";
import { ApiClient } from "../api/client";
import { AuthManager } from "../auth/authManager";
import type { Finding, Scan } from "../api/types";

export class SidebarProvider implements vscode.WebviewViewProvider {
  public static readonly viewId = "securescan.sidebar";

  private view?: vscode.WebviewView;
  private scan: Scan | null = null;
  private findings: Finding[] = [];
  private authenticated = false;

  constructor(
    private extensionUri: vscode.Uri,
    private authManager: AuthManager,
    private client: ApiClient
  ) {}

  async resolveWebviewView(webviewView: vscode.WebviewView): Promise<void> {
    this.view = webviewView;
    webviewView.webview.options = { enableScripts: true };

    webviewView.webview.onDidReceiveMessage(async (msg) => {
      switch (msg.command) {
        case "scan":
          vscode.commands.executeCommand("securescan.scanWorkspace");
          break;
        case "setApiKey":
          vscode.commands.executeCommand("securescan.setApiKey");
          break;
        case "setServerUrl":
          vscode.commands.executeCommand("securescan.setServerUrl");
          break;
        case "openChat":
          vscode.commands.executeCommand("securescan.openChat");
          break;
        case "refresh":
          vscode.commands.executeCommand("securescan.refreshFindings");
          break;
        case "viewFinding":
          vscode.commands.executeCommand("securescan.viewFinding", msg.id);
          break;
        case "generateFix":
          vscode.commands.executeCommand("securescan.generateFix", msg.id);
          break;
        case "updateStatus":
          vscode.commands.executeCommand("securescan.updateStatus", msg.id, msg.status);
          break;
        case "openFile":
          if (msg.path && msg.line) {
            const wsRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? "";
            const fileUri = vscode.Uri.joinPath(vscode.Uri.file(wsRoot), msg.path);
            const doc = await vscode.workspace.openTextDocument(fileUri);
            const line = Math.max(0, (msg.line ?? 1) - 1);
            await vscode.window.showTextDocument(doc, {
              selection: new vscode.Range(line, 0, line, 0),
            });
          }
          break;
      }
    });

    this.authenticated = await this.authManager.isAuthenticated();
    this.updateHtml();
  }

  updateScanResult(scan: Scan, findings: Finding[]): void {
    this.scan = scan;
    this.findings = findings.filter((f) => f.status !== "fixed");
    this.updateHtml();
  }

  setScanning(): void {
    this.scan = null;
    this.findings = [];
    if (this.view) {
      this.view.webview.html = this.getScanningHtml();
    }
  }

  setAuthenticated(value: boolean): void {
    this.authenticated = value;
    this.updateHtml();
  }

  private updateHtml(): void {
    if (!this.view) return;
    this.view.webview.html = this.getFullHtml();
  }

  private getScanningHtml(): string {
    return wrapHtml(`
      <div class="scanning">
        <div class="spinner"></div>
        <p>Scan in progress...</p>
      </div>
    `);
  }

  private getFullHtml(): string {
    if (!this.authenticated) {
      return wrapHtml(this.getWelcomeSection());
    }

    if (!this.scan) {
      return wrapHtml(`
        ${this.getHeaderSection()}
        <div class="empty-state">
          <span class="codicon">$(shield)</span>
          <p>No scan results yet</p>
          <button class="primary" onclick="send('scan')">Scan Workspace</button>
          <button class="secondary" onclick="send('openChat')">Open Security Chat</button>
        </div>
      `);
    }

    return wrapHtml(`
      ${this.getHeaderSection()}
      ${this.getScoreSection()}
      ${this.getSeveritySection()}
      ${this.getActionsSection()}
      ${this.getFindingsListSection()}
    `);
  }

  private getWelcomeSection(): string {
    return `
      <div class="welcome">
        <h2>SecureScan</h2>
        <p class="subtitle">Security scanning for your code</p>
        <div class="setup-steps">
          <div class="step">
            <span class="step-num">1</span>
            <div>
              <strong>Set Server URL</strong>
              <p class="hint">Your SecureScan instance</p>
            </div>
          </div>
          <button class="primary full" onclick="send('setServerUrl')">Set Server URL</button>
          <div class="step">
            <span class="step-num">2</span>
            <div>
              <strong>Set API Key</strong>
              <p class="hint">From Settings > Integrations</p>
            </div>
          </div>
          <button class="primary full" onclick="send('setApiKey')">Set API Key</button>
        </div>
      </div>
    `;
  }

  private getHeaderSection(): string {
    return `
      <div class="header">
        <h3>SecureScan</h3>
        <div class="header-actions">
          <button class="icon-btn" onclick="send('refresh')" title="Refresh">&#x21bb;</button>
          <button class="icon-btn" onclick="send('setApiKey')" title="Settings">&#x2699;</button>
        </div>
      </div>
    `;
  }

  private getScoreSection(): string {
    const score = Math.round(this.scan?.security_score ?? 0);
    const color = score >= 80 ? "#22c55e" : score >= 50 ? "#eab308" : "#ef4444";
    const circumference = 2 * Math.PI * 40;
    const offset = circumference - (score / 100) * circumference;

    return `
      <div class="score-card">
        <div class="score-ring">
          <svg width="100" height="100" viewBox="0 0 100 100">
            <circle cx="50" cy="50" r="40" fill="none" stroke="var(--vscode-widget-border)" stroke-width="6"/>
            <circle cx="50" cy="50" r="40" fill="none" stroke="${color}" stroke-width="6"
              stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"
              stroke-linecap="round" transform="rotate(-90 50 50)"/>
            <text x="50" y="50" text-anchor="middle" dominant-baseline="central"
              fill="var(--vscode-foreground)" font-size="20" font-weight="bold">${score}</text>
            <text x="50" y="65" text-anchor="middle" fill="var(--vscode-descriptionForeground)" font-size="9">/100</text>
          </svg>
        </div>
        <div class="score-meta">
          <span class="total-findings">${this.scan?.total_findings ?? 0} findings</span>
          <span class="scan-date">${this.scan?.completed_at ? new Date(this.scan.completed_at).toLocaleDateString() : ""}</span>
        </div>
      </div>
    `;
  }

  private getSeveritySection(): string {
    const s = this.scan;
    if (!s) return "";

    const bars = [
      { label: "Critical", count: s.critical_count, color: "#ef4444" },
      { label: "High", count: s.high_count, color: "#f97316" },
      { label: "Medium", count: s.medium_count, color: "#eab308" },
      { label: "Low", count: s.low_count, color: "#3b82f6" },
    ].filter((b) => b.count > 0);

    const max = Math.max(...bars.map((b) => b.count), 1);

    return `
      <div class="severity-section">
        <h4>Severity Breakdown</h4>
        ${bars
          .map(
            (b) => `
          <div class="sev-row">
            <span class="sev-label">${b.label}</span>
            <div class="sev-bar-bg">
              <div class="sev-bar" style="width: ${(b.count / max) * 100}%; background: ${b.color}"></div>
            </div>
            <span class="sev-count">${b.count}</span>
          </div>`
          )
          .join("")}
      </div>
    `;
  }

  private getActionsSection(): string {
    return `
      <div class="actions">
        <button class="primary full" onclick="send('scan')">Re-scan Workspace</button>
        <button class="secondary full" onclick="send('openChat')">Security Chat</button>
      </div>
    `;
  }

  private getFindingsListSection(): string {
    if (this.findings.length === 0) return "";

    const sevOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const sorted = [...this.findings].sort(
      (a, b) => (sevOrder[a.severity] ?? 5) - (sevOrder[b.severity] ?? 5)
    );
    const display = sorted.slice(0, 50);

    const sevColors: Record<string, string> = {
      critical: "#ef4444",
      high: "#f97316",
      medium: "#eab308",
      low: "#3b82f6",
      info: "#6b7280",
    };

    return `
      <div class="findings-list">
        <h4>Findings <span class="count">${this.findings.length}</span></h4>
        ${display
          .map(
            (f) => `
          <div class="finding-card" onclick="send('openFile', '${escapeAttr(f.file_path)}', ${f.line_start ?? 1})">
            <div class="finding-header">
              <span class="sev-dot" style="background:${sevColors[f.severity] ?? "#6b7280"}"></span>
              <span class="finding-title">${escapeHtml(f.title)}</span>
            </div>
            <div class="finding-meta">
              ${escapeHtml(f.file_path)}:${f.line_start ?? "?"} · ${f.tool}
            </div>
            <div class="finding-actions">
              <button class="small" onclick="event.stopPropagation(); send('generateFix', '${f.id}')">Fix</button>
              <button class="small ghost" onclick="event.stopPropagation(); send('viewFinding', '${f.id}')">Details</button>
              <button class="small ghost" onclick="event.stopPropagation(); send('updateStatus', '${f.id}', 'false_positive')">FP</button>
            </div>
          </div>`
          )
          .join("")}
        ${this.findings.length > 50 ? `<p class="more">+ ${this.findings.length - 50} more...</p>` : ""}
      </div>
    `;
  }
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function escapeAttr(text: string): string {
  return text.replace(/'/g, "\\'").replace(/\\/g, "\\\\");
}

function wrapHtml(body: string): string {
  return `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); background: var(--vscode-sideBar-background); padding: 12px; font-size: 13px; }

  /* Welcome */
  .welcome { text-align: center; padding-top: 20px; }
  .welcome h2 { font-size: 18px; margin-bottom: 4px; }
  .subtitle { color: var(--vscode-descriptionForeground); margin-bottom: 20px; }
  .setup-steps { text-align: left; }
  .step { display: flex; align-items: center; gap: 10px; margin: 12px 0 6px; }
  .step-num { width: 24px; height: 24px; border-radius: 50%; background: var(--vscode-button-background); color: var(--vscode-button-foreground); display: flex; align-items: center; justify-content: center; font-weight: bold; font-size: 12px; flex-shrink: 0; }
  .hint { color: var(--vscode-descriptionForeground); font-size: 11px; margin-top: 2px; }

  /* Header */
  .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
  .header h3 { font-size: 14px; }
  .header-actions { display: flex; gap: 4px; }
  .icon-btn { background: none; border: none; color: var(--vscode-foreground); cursor: pointer; font-size: 16px; padding: 4px; border-radius: 4px; opacity: 0.7; }
  .icon-btn:hover { opacity: 1; background: var(--vscode-toolbar-hoverBackground); }

  /* Score */
  .score-card { display: flex; flex-direction: column; align-items: center; margin-bottom: 16px; padding: 12px; border: 1px solid var(--vscode-widget-border); border-radius: 8px; }
  .score-meta { display: flex; justify-content: space-between; width: 100%; margin-top: 8px; color: var(--vscode-descriptionForeground); font-size: 12px; }

  /* Severity bars */
  .severity-section { margin-bottom: 16px; }
  .severity-section h4 { font-size: 12px; color: var(--vscode-descriptionForeground); text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 8px; }
  .sev-row { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; }
  .sev-label { width: 55px; font-size: 12px; }
  .sev-bar-bg { flex: 1; height: 8px; background: var(--vscode-widget-border); border-radius: 4px; overflow: hidden; }
  .sev-bar { height: 100%; border-radius: 4px; transition: width 0.3s; }
  .sev-count { width: 24px; text-align: right; font-size: 12px; font-weight: bold; }

  /* Buttons */
  button { cursor: pointer; border: none; border-radius: 4px; font-size: 12px; padding: 6px 12px; }
  .primary { background: var(--vscode-button-background); color: var(--vscode-button-foreground); }
  .primary:hover { background: var(--vscode-button-hoverBackground); }
  .secondary { background: var(--vscode-button-secondaryBackground); color: var(--vscode-button-secondaryForeground); }
  .secondary:hover { background: var(--vscode-button-secondaryHoverBackground); }
  .full { width: 100%; margin-bottom: 6px; padding: 8px; }
  .small { padding: 2px 8px; font-size: 11px; background: var(--vscode-button-background); color: var(--vscode-button-foreground); }
  .small:hover { background: var(--vscode-button-hoverBackground); }
  .ghost { background: transparent; color: var(--vscode-foreground); border: 1px solid var(--vscode-widget-border); }
  .ghost:hover { background: var(--vscode-toolbar-hoverBackground); }

  /* Actions */
  .actions { margin-bottom: 16px; }

  /* Empty state */
  .empty-state { text-align: center; padding: 24px 0; }
  .empty-state p { color: var(--vscode-descriptionForeground); margin: 8px 0 16px; }

  /* Scanning */
  .scanning { text-align: center; padding: 40px 0; }
  .spinner { width: 32px; height: 32px; border: 3px solid var(--vscode-widget-border); border-top-color: var(--vscode-button-background); border-radius: 50%; animation: spin 0.8s linear infinite; margin: 0 auto 12px; }
  @keyframes spin { to { transform: rotate(360deg); } }

  /* Findings list */
  .findings-list h4 { font-size: 12px; color: var(--vscode-descriptionForeground); text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 8px; }
  .count { background: var(--vscode-badge-background); color: var(--vscode-badge-foreground); padding: 1px 6px; border-radius: 10px; font-size: 11px; margin-left: 4px; }
  .finding-card { padding: 8px; border: 1px solid var(--vscode-widget-border); border-radius: 6px; margin-bottom: 6px; cursor: pointer; transition: background 0.15s; }
  .finding-card:hover { background: var(--vscode-list-hoverBackground); }
  .finding-header { display: flex; align-items: center; gap: 6px; margin-bottom: 3px; }
  .sev-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
  .finding-title { font-size: 12px; font-weight: 500; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .finding-meta { font-size: 11px; color: var(--vscode-descriptionForeground); margin-bottom: 6px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .finding-actions { display: flex; gap: 4px; }
  .more { text-align: center; color: var(--vscode-descriptionForeground); font-size: 12px; margin-top: 8px; }
</style>
</head>
<body>
  ${body}
  <script>
    const vscode = acquireVsCodeApi();
    function send(command, id, extra) {
      vscode.postMessage({ command, id, path: id, line: extra, status: extra });
    }
  </script>
</body>
</html>`;
}
