import { describe, it, expect, beforeEach } from "vitest";
import { createMockSecretStorage } from "../mocks/vscode";
import { AuthManager } from "../../src/auth/authManager";

describe("AuthManager", () => {
  let authManager: AuthManager;
  let secrets: ReturnType<typeof createMockSecretStorage>;

  beforeEach(() => {
    secrets = createMockSecretStorage();
    authManager = new AuthManager(secrets as never);
  });

  describe("setApiKey", () => {
    it("should store a valid API key", async () => {
      await authManager.setApiKey("sk_abc123def456");
      expect(secrets.store).toHaveBeenCalledWith(
        "securescan.apiKey",
        "sk_abc123def456"
      );
    });

    it("should reject keys not starting with sk_", async () => {
      await expect(authManager.setApiKey("invalid_key")).rejects.toThrow(
        "Invalid API key format"
      );
    });

    it("should reject empty keys", async () => {
      await expect(authManager.setApiKey("")).rejects.toThrow(
        "Invalid API key format"
      );
    });
  });

  describe("getApiKey", () => {
    it("should return undefined when no key is stored", async () => {
      const key = await authManager.getApiKey();
      expect(key).toBeUndefined();
    });

    it("should return the stored key", async () => {
      await authManager.setApiKey("sk_test_key_12345");
      const key = await authManager.getApiKey();
      expect(key).toBe("sk_test_key_12345");
    });
  });

  describe("clearApiKey", () => {
    it("should remove the stored key", async () => {
      await authManager.setApiKey("sk_to_remove");
      await authManager.clearApiKey();
      const key = await authManager.getApiKey();
      expect(key).toBeUndefined();
    });

    it("should call secrets.delete", async () => {
      await authManager.clearApiKey();
      expect(secrets.delete).toHaveBeenCalledWith("securescan.apiKey");
    });
  });

  describe("isAuthenticated", () => {
    it("should return false when no key is stored", async () => {
      expect(await authManager.isAuthenticated()).toBe(false);
    });

    it("should return true when a key is stored", async () => {
      await authManager.setApiKey("sk_auth_test");
      expect(await authManager.isAuthenticated()).toBe(true);
    });
  });
});
