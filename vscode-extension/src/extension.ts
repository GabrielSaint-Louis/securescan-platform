import * as vscode from "vscode";
import { ApiClient } from "./api/client";
import { AuthManager } from "./auth/authManager";
import { registerAuthCommands } from "./commands/authCommands";
import { registerFindingCommands } from "./commands/findingCommands";
import { registerScanCommands } from "./commands/scanCommands";
import {
  DiagnosticsManager,
  SecureScanCodeActionProvider,
} from "./scanning/diagnosticsManager";
import { ScanManager } from "./scanning/scanManager";
import { ChatPanel } from "./views/chatPanel";
import { FindingDetailPanel } from "./views/findingDetailPanel";
import { FindingsTreeProvider } from "./views/findingsTreeProvider";
import { SidebarProvider } from "./views/sidebarProvider";
import { StatusBarManager } from "./views/statusBarManager";

let scanManager: ScanManager;
let diagnosticsManager: DiagnosticsManager;
let statusBarManager: StatusBarManager;
let treeProvider: FindingsTreeProvider;
let sidebarProvider: SidebarProvider;

export function activate(context: vscode.ExtensionContext): void {
  const authManager = new AuthManager(context.secrets);
  const client = new ApiClient(() => authManager.getApiKey());

  diagnosticsManager = new DiagnosticsManager(client);
  scanManager = new ScanManager(client);
  statusBarManager = new StatusBarManager();
  treeProvider = new FindingsTreeProvider();
  sidebarProvider = new SidebarProvider(
    context.extensionUri,
    authManager,
    client
  );

  // Register sidebar webview
  const sidebarDisposable = vscode.window.registerWebviewViewProvider(
    SidebarProvider.viewId,
    sidebarProvider
  );

  // Register tree view
  const treeView = vscode.window.createTreeView("securescan.findingsTree", {
    treeDataProvider: treeProvider,
    showCollapseAll: true,
  });

  // Register code action provider for all files
  const codeActionProvider = vscode.languages.registerCodeActionsProvider(
    { scheme: "file" },
    new SecureScanCodeActionProvider(),
    { providedCodeActionKinds: SecureScanCodeActionProvider.providedCodeActionKinds }
  );

  // Register commands — finding detail uses cached findings first, API fallback
  registerAuthCommands(context, authManager);
  registerScanCommands(context, scanManager);
  registerFindingCommands(context, client, (findingId) => {
    // Try to find the finding in cache first to avoid 404
    const cached = scanManager.currentFindings.find((f) => f.id === findingId);
    FindingDetailPanel.show(findingId, client, context.extensionUri, cached);
  });

  // Toggle group by command
  context.subscriptions.push(
    vscode.commands.registerCommand("securescan.toggleGroupBy", () =>
      treeProvider.toggleGroupBy()
    )
  );

  // Chat command
  context.subscriptions.push(
    vscode.commands.registerCommand(
      "securescan.openChat",
      (findingId?: string) => ChatPanel.show(client, findingId)
    )
  );

  // Wire up scan events
  const workspaceRoot =
    vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? "";

  scanManager.onScanStarted(() => {
    sidebarProvider.setScanning();
  });

  scanManager.onScanProgress((scan) => {
    statusBarManager.setScanning(scan.status);
  });

  scanManager.onScanCompleted(({ scan, findings }) => {
    statusBarManager.setScanResult(scan);
    treeProvider.setFindings(findings, workspaceRoot);
    diagnosticsManager.setFindings(findings, workspaceRoot);
    sidebarProvider.updateScanResult(scan, findings);
  });

  scanManager.onScanFailed(() => {
    statusBarManager.setIdle();
  });

  // Update sidebar auth state when API key changes
  context.subscriptions.push(
    vscode.commands.registerCommand("securescan._authChanged", async () => {
      const authed = await authManager.isAuthenticated();
      sidebarProvider.setAuthenticated(authed);
    })
  );

  // Auto-scan on save
  let saveTimer: ReturnType<typeof setTimeout> | null = null;
  const saveListener = vscode.workspace.onDidSaveTextDocument(() => {
    const config = vscode.workspace.getConfiguration("securescan");
    if (!config.get<boolean>("autoScanOnSave", false)) return;

    if (saveTimer) clearTimeout(saveTimer);
    const debounce = config.get<number>("autoScanDebounceMs", 5000);
    saveTimer = setTimeout(() => {
      scanManager.scanWorkspace();
    }, debounce);
  });

  // Push disposables
  context.subscriptions.push(
    sidebarDisposable,
    treeView,
    codeActionProvider,
    diagnosticsManager,
    scanManager,
    statusBarManager,
    treeProvider,
    saveListener
  );

  // On activation: set idle status and load latest scan if authenticated
  statusBarManager.setIdle();
  authManager.isAuthenticated().then(async (authed) => {
    sidebarProvider.setAuthenticated(authed);
    if (authed) {
      await scanManager.loadLatestScan();
      try {
        const bounty = await client.getBountyProfile();
        statusBarManager.setBounty(bounty);
      } catch {
        // bounty not available
      }
    }
  });
}

export function deactivate(): void {
  // All disposables are cleaned up via context.subscriptions
}
