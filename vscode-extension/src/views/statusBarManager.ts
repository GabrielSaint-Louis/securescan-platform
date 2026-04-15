import * as vscode from "vscode";
import type { BountyProfile, Scan } from "../api/types";

export class StatusBarManager {
  private scoreItem: vscode.StatusBarItem;
  private bountyItem: vscode.StatusBarItem;

  constructor() {
    this.scoreItem = vscode.window.createStatusBarItem(
      vscode.StatusBarAlignment.Left,
      100
    );
    this.scoreItem.command = "securescan.findingsTree.focus";
    this.scoreItem.tooltip = "SecureScan — Click to open findings";
    this.scoreItem.show();

    this.bountyItem = vscode.window.createStatusBarItem(
      vscode.StatusBarAlignment.Right,
      0
    );
    this.bountyItem.tooltip = "SecureScan Bounty";
  }

  setIdle(): void {
    this.scoreItem.text = "$(shield) SecureScan";
    this.scoreItem.color = undefined;
  }

  setScanning(status: string): void {
    const label = status.charAt(0).toUpperCase() + status.slice(1);
    this.scoreItem.text = `$(loading~spin) ${label}…`;
    this.scoreItem.color = undefined;
  }

  setScanResult(scan: Scan): void {
    const score = scan.security_score ?? 0;
    const c = scan.critical_count;
    const h = scan.high_count;
    const m = scan.medium_count;

    this.scoreItem.text = `$(shield) ${Math.round(score)}/100 | ${c}C ${h}H ${m}M`;
    this.scoreItem.tooltip = `SecureScan — Score: ${score}/100\nCritical: ${c} | High: ${h} | Medium: ${m} | Low: ${scan.low_count}\nTotal: ${scan.total_findings} findings`;

    if (score >= 80) {
      this.scoreItem.color = new vscode.ThemeColor(
        "charts.green"
      );
    } else if (score >= 50) {
      this.scoreItem.color = new vscode.ThemeColor(
        "charts.yellow"
      );
    } else {
      this.scoreItem.color = new vscode.ThemeColor(
        "charts.red"
      );
    }
  }

  setBounty(profile: BountyProfile): void {
    const show = vscode.workspace
      .getConfiguration("securescan")
      .get<boolean>("showBountyStatus", true);
    if (!show) {
      this.bountyItem.hide();
      return;
    }

    this.bountyItem.text = `$(star) ${profile.total_points.toLocaleString()} pts | ${profile.level}`;
    this.bountyItem.tooltip = `Streak: ${profile.current_streak} (×${profile.streak_multiplier})\nRank: #${profile.rank ?? "—"}\nNext level: ${profile.next_level_points ?? "MAX"} pts`;
    this.bountyItem.show();
  }

  dispose(): void {
    this.scoreItem.dispose();
    this.bountyItem.dispose();
  }
}
