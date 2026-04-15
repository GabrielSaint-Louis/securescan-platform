import * as vscode from "vscode";
import { ApiClient, ApiError } from "../api/client";
import type { Finding, Scan } from "../api/types";

const POLL_INTERVAL_MS = 3000;
const TERMINAL_STATUSES = new Set(["completed", "failed"]);

export class ScanManager {
  private currentScanId: string | null = null;
  private findings: Finding[] = [];
  private lastScan: Scan | null = null;

  private readonly _onScanStarted = new vscode.EventEmitter<string>();
  private readonly _onScanProgress = new vscode.EventEmitter<Scan>();
  private readonly _onScanCompleted = new vscode.EventEmitter<{
    scan: Scan;
    findings: Finding[];
  }>();
  private readonly _onScanFailed = new vscode.EventEmitter<Scan>();

  readonly onScanStarted = this._onScanStarted.event;
  readonly onScanProgress = this._onScanProgress.event;
  readonly onScanCompleted = this._onScanCompleted.event;
  readonly onScanFailed = this._onScanFailed.event;

  constructor(private client: ApiClient) {}

  get currentFindings(): Finding[] {
    return this.findings;
  }

  get latestScan(): Scan | null {
    return this.lastScan;
  }

  async scanWorkspace(): Promise<void> {
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders || workspaceFolders.length === 0) {
      vscode.window.showErrorMessage("SecureScan: No workspace folder open.");
      return;
    }

    const cwd = workspaceFolders[0].uri.fsPath;
    const remoteUrl = await this.getGitRemoteUrl(cwd);
    if (!remoteUrl) {
      vscode.window.showErrorMessage(
        "SecureScan: Could not detect a git remote URL in this workspace."
      );
      return;
    }

    try {
      const scan = await this.client.createScan(remoteUrl);
      this.currentScanId = scan.id;
      this._onScanStarted.fire(scan.id);
      vscode.window.showInformationMessage(
        `SecureScan: Scan started (${scan.id.slice(0, 8)}…)`
      );
      await this.pollScan(scan.id);
    } catch (e: unknown) {
      if (e instanceof ApiError) {
        vscode.window.showErrorMessage(`SecureScan: ${e.detail}`);
      } else {
        vscode.window.showErrorMessage(
          `SecureScan: ${e instanceof Error ? e.message : String(e)}`
        );
      }
    }
  }

  async loadLatestScan(): Promise<void> {
    try {
      const response = await this.client.listScans();
      const scans = response.results ?? [];
      const completed = scans.find((s) => s.status === "completed");
      if (completed) {
        this.lastScan = completed;
        const findingsRes = await this.client.getFindings(completed.id);
        this.findings = findingsRes.results ?? [];
        this._onScanCompleted.fire({
          scan: completed,
          findings: this.findings,
        });
      }
    } catch {
      // silently fail on startup
    }
  }

  private async pollScan(scanId: string): Promise<void> {
    const poll = async (): Promise<void> => {
      try {
        const scan = await this.client.getScan(scanId);
        this.lastScan = scan;
        this._onScanProgress.fire(scan);

        if (scan.status === "completed") {
          const findingsRes = await this.client.getFindings(scanId);
          this.findings = findingsRes.results ?? [];
          this._onScanCompleted.fire({ scan, findings: this.findings });
          vscode.window.showInformationMessage(
            `SecureScan: Scan complete — ${scan.total_findings} findings, score ${scan.security_score ?? "N/A"}/100`
          );
          return;
        }

        if (scan.status === "failed") {
          this._onScanFailed.fire(scan);
          vscode.window.showErrorMessage(
            `SecureScan: Scan failed — ${scan.error_message || "Unknown error"}`
          );
          return;
        }

        if (!TERMINAL_STATUSES.has(scan.status)) {
          setTimeout(() => poll(), POLL_INTERVAL_MS);
        }
      } catch (e: unknown) {
        vscode.window.showErrorMessage(
          `SecureScan: Polling error — ${e instanceof Error ? e.message : String(e)}`
        );
      }
    };

    await poll();
  }

  private async getGitRemoteUrl(cwd: string): Promise<string | null> {
    try {
      const { exec } = await import("child_process");
      return new Promise((resolve) => {
        exec(
          "git remote get-url origin",
          { cwd },
          (err, stdout) => {
            if (err) {
              resolve(null);
            } else {
              resolve(stdout.trim() || null);
            }
          }
        );
      });
    } catch {
      return null;
    }
  }

  dispose(): void {
    this._onScanStarted.dispose();
    this._onScanProgress.dispose();
    this._onScanCompleted.dispose();
    this._onScanFailed.dispose();
  }
}
