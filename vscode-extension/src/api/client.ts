import * as vscode from "vscode";
import type {
  BountyProfile,
  ChatRequest,
  ChatResponse,
  Finding,
  FixResult,
  PaginatedResponse,
  Scan,
} from "./types";

export class ApiError extends Error {
  constructor(
    public statusCode: number,
    public detail: string
  ) {
    super(`API ${statusCode}: ${detail}`);
    this.name = "ApiError";
  }
}

export class ApiClient {
  private getApiKey: () => Promise<string | undefined>;

  constructor(getApiKey: () => Promise<string | undefined>) {
    this.getApiKey = getApiKey;
  }

  private getBaseUrl(): string {
    const url = vscode.workspace
      .getConfiguration("securescan")
      .get<string>("serverUrl", "");
    return url.replace(/\/+$/, "");
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown
  ): Promise<T> {
    const baseUrl = this.getBaseUrl();
    if (!baseUrl) {
      throw new Error(
        "SecureScan server URL not configured. Use 'SecureScan: Set Server URL'."
      );
    }

    const apiKey = await this.getApiKey();
    if (!apiKey) {
      throw new Error(
        "API key not set. Use 'SecureScan: Set API Key'."
      );
    }

    const headers: Record<string, string> = {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
    };

    const url = `${baseUrl}${path}`;
    const options: RequestInit = { method, headers };
    if (body) {
      options.body = JSON.stringify(body);
    }

    const response = await fetch(url, options);

    if (response.status === 429) {
      throw new ApiError(429, "Rate limit reached. Please try again later.");
    }

    if (!response.ok) {
      let detail = response.statusText;
      try {
        const err = await response.json();
        detail = err.detail || err.error || JSON.stringify(err);
      } catch {
        // use statusText
      }
      throw new ApiError(response.status, detail);
    }

    if (response.status === 204) {
      return undefined as T;
    }

    return response.json() as Promise<T>;
  }

  // --- Scans ---

  async createScan(sourceUrl: string): Promise<Scan> {
    return this.request<Scan>("POST", "/api/scanner/scans/", {
      source_type: "git",
      source_url: sourceUrl,
    });
  }

  async getScan(scanId: string): Promise<Scan> {
    return this.request<Scan>("GET", `/api/scanner/scans/${scanId}/`);
  }

  async listScans(): Promise<PaginatedResponse<Scan>> {
    return this.request<PaginatedResponse<Scan>>(
      "GET",
      "/api/scanner/scans/?page_size=10"
    );
  }

  // --- Findings ---

  async getFindings(
    scanId: string,
    pageSize = 200
  ): Promise<PaginatedResponse<Finding>> {
    return this.request<PaginatedResponse<Finding>>(
      "GET",
      `/api/scanner/scans/${scanId}/findings/?page_size=${pageSize}&show_all=true`
    );
  }

  async getFinding(findingId: string): Promise<Finding> {
    return this.request<Finding>(
      "GET",
      `/api/scanner/findings/${findingId}/`
    );
  }

  async generateFix(findingId: string): Promise<FixResult> {
    return this.request<FixResult>(
      "POST",
      `/api/scanner/findings/${findingId}/fix/`
    );
  }

  async applyFix(findingId: string): Promise<{ status: string }> {
    return this.request<{ status: string }>(
      "POST",
      `/api/scanner/findings/${findingId}/apply/`
    );
  }

  async updateFindingStatus(
    findingId: string,
    status: string
  ): Promise<Finding> {
    return this.request<Finding>(
      "POST",
      `/api/scanner/findings/${findingId}/status/`,
      { status }
    );
  }

  // --- Chat ---

  async chat(req: ChatRequest): Promise<ChatResponse> {
    return this.request<ChatResponse>("POST", "/api/scanner/chat/", req);
  }

  // --- Stats ---

  async getStats(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      "GET",
      "/api/scanner/stats/"
    );
  }

  // --- Bounty ---

  async getBountyProfile(): Promise<BountyProfile> {
    return this.request<BountyProfile>("GET", "/api/bounty/me/");
  }
}
