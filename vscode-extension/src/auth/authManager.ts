import * as vscode from "vscode";

const API_KEY_SECRET = "securescan.apiKey";

export class AuthManager {
  constructor(private secrets: vscode.SecretStorage) {}

  async getApiKey(): Promise<string | undefined> {
    return this.secrets.get(API_KEY_SECRET);
  }

  async setApiKey(key: string): Promise<void> {
    if (!key.startsWith("sk_")) {
      throw new Error("Invalid API key format. Must start with 'sk_'.");
    }
    await this.secrets.store(API_KEY_SECRET, key);
  }

  async clearApiKey(): Promise<void> {
    await this.secrets.delete(API_KEY_SECRET);
  }

  async isAuthenticated(): Promise<boolean> {
    const key = await this.getApiKey();
    return !!key;
  }
}
