import * as vscode from "vscode";
import { ApiClient, ApiError } from "../api/client";

export function registerFindingCommands(
  context: vscode.ExtensionContext,
  client: ApiClient,
  openDetailPanel: (findingId: string) => void
): void {
  context.subscriptions.push(
    vscode.commands.registerCommand(
      "securescan.viewFinding",
      (findingId?: string) => {
        if (findingId) openDetailPanel(findingId);
      }
    ),

    vscode.commands.registerCommand(
      "securescan.generateFix",
      async (findingId?: string) => {
        if (!findingId) return;
        await vscode.window.withProgress(
          {
            location: vscode.ProgressLocation.Notification,
            title: "SecureScan: Generating AI fix…",
            cancellable: false,
          },
          async () => {
            try {
              const result = await client.generateFix(findingId);
              if (result.is_false_positive) {
                vscode.window.showInformationMessage(
                  "SecureScan: AI determined this is likely a false positive."
                );
                return;
              }
              openDetailPanel(findingId);
              vscode.window.showInformationMessage(
                "SecureScan: AI fix generated. View the details panel."
              );
            } catch (e: unknown) {
              if (e instanceof ApiError && e.statusCode === 429) {
                vscode.window.showWarningMessage(
                  "SecureScan: Rate limit reached (20 fixes/hour). Try again later."
                );
              } else {
                vscode.window.showErrorMessage(
                  `SecureScan: ${e instanceof Error ? e.message : String(e)}`
                );
              }
            }
          }
        );
      }
    ),

    vscode.commands.registerCommand(
      "securescan.applyFix",
      async (findingId?: string) => {
        if (!findingId) return;
        try {
          await client.applyFix(findingId);
          vscode.window.showInformationMessage(
            "SecureScan: Fix applied and PR created."
          );
        } catch (e: unknown) {
          vscode.window.showErrorMessage(
            `SecureScan: ${e instanceof Error ? e.message : String(e)}`
          );
        }
      }
    ),

    vscode.commands.registerCommand(
      "securescan.updateStatus",
      async (findingId?: string, status?: string) => {
        if (!findingId) return;

        if (!status) {
          const pick = await vscode.window.showQuickPick(
            [
              { label: "Open", value: "open" },
              { label: "False Positive", value: "false_positive" },
              { label: "Accepted Risk", value: "accepted_risk" },
              { label: "Fixed", value: "fixed" },
            ],
            { placeHolder: "Select new status" }
          );
          if (!pick) return;
          status = pick.value;
        }

        try {
          await client.updateFindingStatus(findingId, status);
          vscode.window.showInformationMessage(
            `SecureScan: Finding marked as ${status.replace("_", " ")}.`
          );
          vscode.commands.executeCommand("securescan.refreshFindings");
        } catch (e: unknown) {
          vscode.window.showErrorMessage(
            `SecureScan: ${e instanceof Error ? e.message : String(e)}`
          );
        }
      }
    )
  );
}
