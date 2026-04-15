import { describe, it, expect, beforeEach, vi } from "vitest";
import { ApiClient, ApiError } from "../../src/api/client";
import {
  mockFindingCritical,
  mockFixResult,
} from "../mocks/fixtures";

const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);

function mockResponse(data: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? "OK" : "Error",
    json: () => Promise.resolve(data),
    headers: new Headers(),
  } as Response;
}

describe("Finding Actions (Functional)", () => {
  let client: ApiClient;

  beforeEach(() => {
    vi.clearAllMocks();
    client = new ApiClient(() => Promise.resolve("sk_test"));
  });

  describe("Generate Fix flow", () => {
    it("should generate and return fix result", async () => {
      mockFetch.mockResolvedValueOnce(mockResponse(mockFixResult));

      const result = await client.generateFix("f001");

      expect(result.fixed_code).toBeTruthy();
      expect(result.fix_explanation).toBeTruthy();
      expect(result.is_false_positive).toBe(false);
    });

    it("should handle false positive detection", async () => {
      mockFetch.mockResolvedValueOnce(
        mockResponse({ ...mockFixResult, is_false_positive: true })
      );

      const result = await client.generateFix("f001");
      expect(result.is_false_positive).toBe(true);
    });

    it("should handle rate limit (429)", async () => {
      mockFetch.mockResolvedValueOnce(mockResponse({}, 429));

      try {
        await client.generateFix("f001");
        expect.unreachable("Should have thrown");
      } catch (e) {
        expect(e).toBeInstanceOf(ApiError);
        expect((e as ApiError).statusCode).toBe(429);
      }
    });
  });

  describe("Status update flow", () => {
    it("should cycle through all statuses", async () => {
      const statuses = ["open", "false_positive", "accepted_risk", "fixed"];

      for (const status of statuses) {
        mockFetch.mockResolvedValueOnce(
          mockResponse({ ...mockFindingCritical, status })
        );

        const result = await client.updateFindingStatus("f001", status);
        expect(result.status).toBe(status);
      }

      expect(mockFetch).toHaveBeenCalledTimes(4);
    });
  });

  describe("Apply fix flow", () => {
    it("should apply fix and return status", async () => {
      mockFetch.mockResolvedValueOnce(
        mockResponse({ status: "applied", pr_url: "https://github.com/pr/1" })
      );

      const result = await client.applyFix("f001");
      expect(result.status).toBe("applied");
    });
  });

  describe("Get finding detail", () => {
    it("should fetch a single finding", async () => {
      mockFetch.mockResolvedValueOnce(mockResponse(mockFindingCritical));

      const result = await client.getFinding("f001");
      expect(result.id).toBe("f001");
      expect(result.severity).toBe("critical");
      expect(result.title).toBe("SQL Injection vulnerability");
    });
  });
});
