import * as vscode from "vscode";
import { AuthManager } from "../auth/authManager";

export function registerAuthCommands(
  context: vscode.ExtensionContext,
  authManager: AuthManager
): void {
  context.subscriptions.push(
    vscode.commands.registerCommand("securescan.setApiKey", async () => {
      const key = await vscode.window.showInputBox({
        prompt: "Enter your SecureScan API key",
        placeHolder: "sk_...",
        password: true,
        ignoreFocusOut: true,
        validateInput: (v) =>
          v && !v.startsWith("sk_")
            ? "API key must start with 'sk_'"
            : undefined,
      });
      if (key) {
        try {
          await authManager.setApiKey(key);
          vscode.window.showInformationMessage("SecureScan: API key saved.");
          vscode.commands.executeCommand("securescan._authChanged");
        } catch (e: unknown) {
          vscode.window.showErrorMessage(
            `SecureScan: ${e instanceof Error ? e.message : String(e)}`
          );
        }
      }
    }),

    vscode.commands.registerCommand("securescan.setServerUrl", async () => {
      const current = vscode.workspace
        .getConfiguration("securescan")
        .get<string>("serverUrl", "");
      const url = await vscode.window.showInputBox({
        prompt: "Enter the SecureScan server URL",
        placeHolder: "https://securescan.example.com",
        value: current,
        ignoreFocusOut: true,
        validateInput: (v) => {
          if (!v) return "URL is required";
          try {
            new URL(v);
            return undefined;
          } catch {
            return "Invalid URL";
          }
        },
      });
      if (url) {
        await vscode.workspace
          .getConfiguration("securescan")
          .update("serverUrl", url.replace(/\/+$/, ""), vscode.ConfigurationTarget.Global);
        vscode.window.showInformationMessage("SecureScan: Server URL saved.");
      }
    }),

    vscode.commands.registerCommand("securescan.logout", async () => {
      await authManager.clearApiKey();
      vscode.window.showInformationMessage("SecureScan: API key removed.");
      vscode.commands.executeCommand("securescan._authChanged");
    })
  );
}
