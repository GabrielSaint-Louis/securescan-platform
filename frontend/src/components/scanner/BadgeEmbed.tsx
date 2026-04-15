"use client";

import { useState } from "react";
import toast from "react-hot-toast";
import { useTranslation } from "@/i18n";
import api from "@/lib/api";

interface BadgeEmbedProps {
  sourceUrl: string;
}

function extractOwnerRepo(url: string): { owner: string; repo: string } | null {
  const match = url.match(/github\.com\/([^/]+)\/([^/]+?)(?:\.git)?(?:\/)?$/);
  if (!match) return null;
  return { owner: match[1], repo: match[2] };
}

export default function BadgeEmbed({ sourceUrl }: BadgeEmbedProps) {
  const { t } = useTranslation();
  const [loading, setLoading] = useState(false);
  const [prUrl, setPrUrl] = useState<string | null>(null);

  const parsed = extractOwnerRepo(sourceUrl);
  if (!parsed) return null;

  const badgeUrl = `${typeof window !== "undefined" ? window.location.origin : ""}/api/scanner/badge/${parsed.owner}/${parsed.repo}.svg`;

  const handleCreatePr = async () => {
    setLoading(true);
    try {
      const res = await api.post(`/api/scanner/badge/${parsed.owner}/${parsed.repo}/pr/`);
      setPrUrl(res.data.pr_url);
      toast.success("PR created!");
    } catch (err: unknown) {
      const axiosErr = err as { response?: { data?: { error?: string } } };
      toast.error(axiosErr.response?.data?.error || "Failed to create PR");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="rounded-xl border border-(--border) bg-(--bg-card) p-5">
      <div className="flex items-center gap-3 mb-4">
        <span className="material-symbols-outlined text-lg text-(--accent)">badge</span>
        <h3 className="text-sm font-semibold text-(--text)">
          {t("app.badge.title") || "Security Badge"}
        </h3>
      </div>

      {/* Badge preview */}
      <div className="mb-4 flex items-center gap-3 rounded-lg bg-(--bg-main) border border-(--border) px-4 py-3">
        <img src={badgeUrl} alt="SecureScan Badge" className="h-5" />
        <span className="text-xs text-(--text-muted)">
          {t("app.badge.preview") || "Live preview — updates after each scan"}
        </span>
      </div>

      {/* Create PR */}
      <p className="text-xs text-(--text-muted) mb-3">
        {t("app.badge.addToReadmeDesc") || "Create a PR that adds the security score badge to your repository's README"}
      </p>

      {prUrl ? (
        <a
          href={prUrl}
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
          onClick={handleCreatePr}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg bg-(--accent) px-4 py-2 text-sm font-medium text-white hover:opacity-90 transition-opacity disabled:opacity-50"
        >
          {loading ? (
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
  );
}
