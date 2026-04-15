import { describe, it, expect, beforeEach, vi } from "vitest";
import { AuthManager } from "../../src/auth/authManager";
import { ApiClient } from "../../src/api/client";
import { createMockSecretStorage } from "../mocks/vscode";
import { mockScanCompleted } from "../mocks/fixtures";

const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);

describe("Auth → API Workflow (Functional)", () => {
  let authManager: AuthManager;
  let client: ApiClient;

  beforeEach(() => {
    vi.clearAllMocks();
    const secrets = createMockSecretStorage();
    authManager = new AuthManager(secrets as never);
    client = new ApiClient(() => authManager.getApiKey());
  });

  it("should fail API calls when not authenticated", async () => {
    await expect(client.getScan("id")).rejects.toThrow("API key not set");
  });

  it("should succeed API calls after setting API key", async () => {
    await authManager.setApiKey("sk_test_key_functional");

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: () => Promise.resolve(mockScanCompleted),
    } as Response);

    const scan = await client.getScan("id");
    expect(scan.id).toBe(mockScanCompleted.id);

    // Verify auth header
    const headers = mockFetch.mock.calls[0][1].headers;
    expect(headers.Authorization).toBe("Bearer sk_test_key_functional");
  });

  it("should fail API calls after logout", async () => {
    await authManager.setApiKey("sk_temporary");
    expect(await authManager.isAuthenticated()).toBe(true);

    await authManager.clearApiKey();
    expect(await authManager.isAuthenticated()).toBe(false);

    await expect(client.getScan("id")).rejects.toThrow("API key not set");
  });

  it("should reject invalid API key format before storing", async () => {
    await expect(authManager.setApiKey("bad_key")).rejects.toThrow();
    expect(await authManager.isAuthenticated()).toBe(false);
  });
});
