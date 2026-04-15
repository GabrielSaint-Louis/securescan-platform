import * as vscode from "vscode";
import { ScanManager } from "../scanning/scanManager";

export function registerScanCommands(
  context: vscode.ExtensionContext,
  scanManager: ScanManager
): void {
  context.subscriptions.push(
    vscode.commands.registerCommand("securescan.scanWorkspace", () =>
      scanManager.scanWorkspace()
    ),

    vscode.commands.registerCommand("securescan.refreshFindings", () =>
      scanManager.loadLatestScan()
    )
  );
}
