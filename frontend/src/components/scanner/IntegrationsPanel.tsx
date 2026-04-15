"use client";

import { useState } from "react";
import toast from "react-hot-toast";
import { useTranslation } from "@/i18n";
import api from "@/lib/api";

interface IntegrationsPanelProps {
  sourceUrl: string;
  sourceType: string;
  githubConnected?: boolean;
}

/* ─── helpers ──────────────────────────────────────────────── */

function extractOwnerRepo(url: string): { owner: string; repo: string } | null {
  const match = url.match(/github\.com\/([^/]+)\/([^/]+?)(?:\.git)?(?:\/)?$/);
  if (!match) return null;
  return { owner: match[1], repo: match[2] };
}

/* ─── component ────────────────────────────────────────────── */

export default function IntegrationsPanel({ sourceUrl, githubConnected }: IntegrationsPanelProps) {
  const { t } = useTranslation();
  const isGithub = sourceUrl?.includes("github.com");
  const parsed = isGithub ? extractOwnerRepo(sourceUrl) : null;

  // Badge PR state
  const [badgePrLoading, setBadgePrLoading] = useState(false);
  const [badgePrUrl, setBadgePrUrl] = useState<string | null>(null);

  const origin = typeof window !== "undefined" ? window.location.origin : "";

  const handleConnectGithub = () => {
    const clientId = process.env.NEXT_PUBLIC_GITHUB_CLIENT_ID || "";
    const redirect = `${origin}/login`;
    window.location.href = `https://github.com/login/oauth/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirect)}&scope=repo+user:email&state=github`;
  };
  const badgeUrl = parsed ? `${origin}/api/scanner/badge/${parsed.owner}/${parsed.repo}.svg` : "";

  const handleBadgePr = async () => {
    if (!parsed) return;
    setBadgePrLoading(true);
    try {
      const res = await api.post(`/api/scanner/badge/${parsed.owner}/${parsed.repo}/pr/`);
      setBadgePrUrl(res.data.pr_url);
      toast.success("PR created!");
    } catch (err: unknown) {
      const axiosErr = err as { response?: { data?: { error?: string } } };
      toast.error(axiosErr.response?.data?.error || "Failed to create PR");
    } finally {
      setBadgePrLoading(false);
    }
  };

  if (!parsed) return null;

  return (
    <section className="rounded-xl border border-(--border) bg-(--bg-card) overflow-hidden">
      {/* Header */}
      <div className="flex border-b border-(--border)">
        <div className="flex items-center gap-2 px-5 py-3 text-xs font-medium text-(--accent) border-b-2 border-(--accent) bg-(--accent)/5">
          <span className="material-symbols-outlined text-base">verified</span>
          {t("app.badge.title") || "Badge"}
        </div>
      </div>

      <div className="p-5">
        {/* ─── Badge Tab ─── */}
        <div>
          {/* Preview */}
          <div className="mb-4 flex items-center gap-3 rounded-lg bg-(--bg-main) border border-(--border) px-4 py-3">
            <img src={badgeUrl} alt="SecureScan Badge" className="h-5" />
            <span className="text-xs text-(--text-muted)">
              {t("app.badge.preview") || "Live preview — updates after each scan"}
            </span>
          </div>

          <p className="text-xs text-(--text-muted) mb-3">
            {t("app.badge.addToReadmeDesc") || "Create a PR that adds the security score badge to your repository's README"}
          </p>

          {!githubConnected ? (
            <div className="flex items-center gap-2 rounded-lg bg-amber-500/10 border border-amber-500/30 px-4 py-2.5">
              <span className="material-symbols-outlined text-base text-amber-400">warning</span>
              <span className="text-xs text-amber-300">
                {t("app.badge.connectGithub") || "Connect your GitHub account to create PRs automatically."}
              </span>
              <button type="button" onClick={handleConnectGithub} className="ml-auto text-xs font-medium text-(--accent) hover:underline">
                {t("app.badge.connectBtn") || "Connect GitHub"}
              </button>
            </div>
          ) : badgePrUrl ? (
            <a
              href={badgePrUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-lg bg-(--accent) px-4 py-2 text-sm font-medium text-white hover:opacity-90 transition-opacity"
            >
              <span className="material-symbols-outlined text-base">open_in_new</span>
              {t("app.findingDetail.viewPr") || "View PR on GitHub"}
            </a>
          ) : (
            <button
              type="button"
              onClick={handleBadgePr}
              disabled={badgePrLoading}
              className="inline-flex items-center gap-2 rounded-lg bg-(--accent) px-4 py-2 text-sm font-medium text-white hover:opacity-90 transition-opacity disabled:opacity-50"
            >
              {badgePrLoading ? (
                <>
                  <span className="material-symbols-outlined text-base animate-spin">progress_activity</span>
                  {t("app.findingDetail.creatingPr") || "Creating PR..."}
                </>
              ) : (
                <>
                  <span className="material-symbols-outlined text-base">merge</span>
                  {t("app.badge.addToReadme") || "Add badge to README"}
                </>
              )}
            </button>
          )}
        </div>
      </div>
    </section>
  );
}
