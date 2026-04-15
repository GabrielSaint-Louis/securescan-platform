import { describe, it, expect, beforeEach, vi, afterEach } from "vitest";
import { ApiClient, ApiError } from "../../src/api/client";
import {
  mockScanCompleted,
  mockFindingCritical,
  mockFixResult,
  mockBountyProfile,
  paginatedResponse,
} from "../mocks/fixtures";

// Mock global fetch
const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);

describe("ApiClient", () => {
  let client: ApiClient;
  const mockGetApiKey = vi.fn(() => Promise.resolve("sk_test_key"));

  beforeEach(() => {
    vi.clearAllMocks();
    client = new ApiClient(mockGetApiKey);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  function mockResponse(data: unknown, status = 200): Response {
    return {
      ok: status >= 200 && status < 300,
      status,
      statusText: status === 200 ? "OK" : "Error",
      json: () => Promise.resolve(data),
      headers: new Headers(),
    } as Response;
  }

  describe("createScan", () => {
    it("should POST to /api/scanner/scans/ with git source", async () => {
      mockFetch.mockResolvedValueOnce(mockResponse(mockScanCompleted));

      const result = await client.createScan("https://github.com/test/repo.git");

      expect(mockFetch).toHaveBeenCalledWith(
        "https://test.securescan.io/api/scanner/scans/",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({
            source_type: "git",
            source_url: "https://github.com/test/repo.git",
          }),
        })
      );
      expect(result.id).toBe(mockScanCompleted.id);
    });
  });

  describe("getScan", () => {
    it("should GET scan by id", async () => {
      mockFetch.mockResolvedValueOnce(mockResponse(mockScanCompleted));

      const result = await client.getScan("aaaa-bbbb-cccc-dddd");

      expect(mockFetch).toHaveBeenCalledWith(
        "https://test.securescan.io/api/scanner/scans/aaaa-bbbb-cccc-dddd/",
        expect.objectContaining({ method: "GET" })
      );
      expect(result.status).toBe("completed");
    });
  });

  describe("getFindings", () => {
    it("should GET findings for a scan", async () => {
      const response = paginatedResponse([mockFindingCritical]);
      mockFetch.mockResolvedValueOnce(mockResponse(response));

      const result = await client.getFindings("aaaa-bbbb-cccc-dddd");

      expect(mockFetch).toHaveBeenCalledWith(
        expect.stringContaining("/api/scanner/scans/aaaa-bbbb-cccc-dddd/findings/"),
        expect.any(Object)
      );
      expect(result.results).toHaveLength(1);
      expect(result.results[0].severity).toBe("critical");
    });

    it("should support custom page size", async () => {
      mockFetch.mockResolvedValueOnce(
        mockResponse(paginatedResponse([]))
      );

      await client.getFindings("scan-id", 50);

      expect(mockFetch).toHaveBeenCalledWith(
        expect.stringContaining("page_size=50"),
        expect.any(Object)
      );
    });
  });

  describe("generateFix", () => {
    it("should POST to generate a fix", async () => {
      mockFetch.mockResolvedValueOnce(mockResponse(mockFixResult));

      const result = await client.generateFix("f001");

      expect(mockFetch).toHaveBeenCalledWith(
        "https://test.securescan.io/api/scanner/findings/f001/fix/",
        expect.objectContaining({ method: "POST" })
      );
      expect(result.fixed_code).toBeTruthy();
    });
  });

  describe("applyFix", () => {
    it("should POST to apply a fix", async () => {
      mockFetch.mockResolvedValueOnce(
        mockResponse({ status: "applied" })
      );

      const result = await client.applyFix("f001");
      expect(result.status).toBe("applied");
    });
  });

  describe("updateFindingStatus", () => {
    it("should POST new status", async () => {
      const updated = { ...mockFindingCritical, status: "false_positive" };
      mockFetch.mockResolvedValueOnce(mockResponse(updated));

      const result = await client.updateFindingStatus("f001", "false_positive");

      expect(result.status).toBe("false_positive");
      expect(mockFetch).toHaveBeenCalledWith(
        expect.stringContaining("/status/"),
        expect.objectContaining({
          body: JSON.stringify({ status: "false_positive" }),
        })
      );
    });
  });

  describe("chat", () => {
    it("should POST a chat message", async () => {
      mockFetch.mockResolvedValueOnce(
        mockResponse({ reply: "Use parameterized queries." })
      );

      const result = await client.chat({
        message: "How to fix SQL injection?",
        lang: "fr",
      });

      expect(result.reply).toContain("parameterized");
    });
  });

  describe("getBountyProfile", () => {
    it("should GET bounty profile", async () => {
      mockFetch.mockResolvedValueOnce(mockResponse(mockBountyProfile));

      const result = await client.getBountyProfile();

      expect(result.total_points).toBe(1250);
      expect(result.level).toBe("Guardian");
    });
  });

  describe("error handling", () => {
    it("should throw ApiError on non-OK response", async () => {
      mockFetch.mockResolvedValueOnce(
        mockResponse({ detail: "Not found" }, 404)
      );

      await expect(client.getScan("bad-id")).rejects.toThrow(ApiError);
      await expect(client.getScan("bad-id")).rejects.toThrow(); // fetch called again
    });

    it("should throw ApiError with 429 rate limit message", async () => {
      mockFetch.mockResolvedValueOnce(
        mockResponse({}, 429)
      );

      try {
        await client.generateFix("f001");
        expect.unreachable("Should have thrown");
      } catch (e) {
        expect(e).toBeInstanceOf(ApiError);
        expect((e as ApiError).statusCode).toBe(429);
        expect((e as ApiError).detail).toContain("Rate limit");
      }
    });

    it("should throw if no API key is set", async () => {
      const noKeyClient = new ApiClient(() => Promise.resolve(undefined));

      await expect(noKeyClient.getScan("id")).rejects.toThrow("API key not set");
    });

    it("should throw if server URL is not configured", async () => {
      // Override config to return empty string
      const { workspace } = await import("vscode");
      vi.mocked(workspace.getConfiguration).mockReturnValueOnce({
        get: vi.fn(() => ""),
        update: vi.fn(),
        has: vi.fn(),
      } as never);

      const freshClient = new ApiClient(mockGetApiKey);
      await expect(freshClient.getScan("id")).rejects.toThrow("server URL");
    });

    it("should set Authorization header with Bearer token", async () => {
      mockFetch.mockResolvedValueOnce(mockResponse(mockScanCompleted));

      await client.getScan("id");

      const call = mockFetch.mock.calls[0];
      expect(call[1].headers.Authorization).toBe("Bearer sk_test_key");
    });
  });
});
