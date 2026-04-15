import * as vscode from "vscode";
import { ApiClient, ApiError } from "../api/client";

interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

export class ChatPanel {
  private static instance: ChatPanel | null = null;
  private panel: vscode.WebviewPanel;
  private history: ChatMessage[] = [];
  private findingId: string | null = null;

  static show(client: ApiClient, findingId?: string): void {
    if (ChatPanel.instance) {
      ChatPanel.instance.panel.reveal();
      if (findingId) {
        ChatPanel.instance.findingId = findingId;
        ChatPanel.instance.history = [];
        ChatPanel.instance.updateHtml();
      }
      return;
    }
    ChatPanel.instance = new ChatPanel(client, findingId ?? null);
  }

  private constructor(
    private client: ApiClient,
    findingId: string | null
  ) {
    this.findingId = findingId;
    this.panel = vscode.window.createWebviewPanel(
      "securescan.chat",
      "SecureScan Chat",
      vscode.ViewColumn.Beside,
      { enableScripts: true, retainContextWhenHidden: true }
    );

    this.panel.onDidDispose(() => {
      ChatPanel.instance = null;
    });

    this.panel.webview.onDidReceiveMessage(async (msg) => {
      if (msg.command === "send" && msg.text) {
        await this.sendMessage(msg.text);
      }
    });

    this.updateHtml();
  }

  private async sendMessage(text: string): Promise<void> {
    this.history.push({ role: "user", content: text });
    this.updateHtml();

    try {
      const response = await this.client.chat({
        message: text,
        history: this.history.slice(0, -1).map((m) => ({
          role: m.role,
          content: m.content,
        })),
        finding_id: this.findingId ?? undefined,
        lang: "fr",
      });

      this.history.push({ role: "assistant", content: response.reply });
    } catch (e: unknown) {
      const errMsg =
        e instanceof ApiError
          ? e.detail
          : e instanceof Error
            ? e.message
            : String(e);
      this.history.push({
        role: "assistant",
        content: `⚠️ Error: ${errMsg}`,
      });
    }

    this.updateHtml();
  }

  private updateHtml(): void {
    const messagesHtml = this.history
      .map(
        (m) =>
          `<div class="msg ${m.role}"><strong>${m.role === "user" ? "You" : "SecureScan AI"}:</strong><div class="content">${escapeHtml(m.content)}</div></div>`
      )
      .join("");

    this.panel.webview.html = `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
  body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); background: var(--vscode-editor-background); margin: 0; display: flex; flex-direction: column; height: 100vh; }
  .messages { flex: 1; overflow-y: auto; padding: 16px; }
  .msg { margin-bottom: 12px; }
  .msg.user strong { color: var(--vscode-textLink-foreground); }
  .msg.assistant strong { color: var(--vscode-charts-green); }
  .content { margin-top: 4px; white-space: pre-wrap; line-height: 1.5; }
  .input-bar { display: flex; padding: 8px 16px; border-top: 1px solid var(--vscode-widget-border); background: var(--vscode-sideBar-background); }
  #input { flex: 1; background: var(--vscode-input-background); color: var(--vscode-input-foreground); border: 1px solid var(--vscode-input-border); padding: 8px; border-radius: 4px; font-size: 13px; resize: none; }
  #input:focus { outline: 1px solid var(--vscode-focusBorder); }
  button { background: var(--vscode-button-background); color: var(--vscode-button-foreground); border: none; padding: 8px 16px; border-radius: 4px; cursor: pointer; margin-left: 8px; }
  button:hover { background: var(--vscode-button-hoverBackground); }
  .empty { color: var(--vscode-descriptionForeground); text-align: center; margin-top: 40px; }
</style>
</head>
<body>
  <div class="messages" id="messages">
    ${messagesHtml || '<p class="empty">Ask any security question. Type a message below.</p>'}
  </div>
  <div class="input-bar">
    <textarea id="input" rows="2" placeholder="Ask about security…"></textarea>
    <button onclick="sendMsg()">Send</button>
  </div>
  <script>
    const vscode = acquireVsCodeApi();
    const input = document.getElementById('input');
    const messages = document.getElementById('messages');

    function sendMsg() {
      const text = input.value.trim();
      if (!text) return;
      vscode.postMessage({ command: 'send', text });
      input.value = '';
    }

    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendMsg();
      }
    });

    // Auto-scroll to bottom
    messages.scrollTop = messages.scrollHeight;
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
