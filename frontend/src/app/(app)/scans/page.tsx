"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import api from "@/lib/api";
import toast from "react-hot-toast";
import ScanStatusBadge from "@/components/scanner/ScanStatusBadge";
import ScanProgressBar from "@/components/scanner/ScanProgressBar";
import { useTranslation } from "@/i18n";

interface ScanSummary {
  id: string;
  source_type: string;
  source_url: string;
  source_filename?: string;
  status: string;
  created_at: string;
  completed_at: string | null;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  security_score: number | null;
  detected_languages: string[];
}

function projectName(scan: ScanSummary): string {
  if (scan.source_type === "dast") {
    return scan.source_filename || scan.source_url || "DAST Scan";
  }
  if (scan.source_url) {
    const parts = scan.source_url.replace(/\.git$/, "").split("/");
    return parts[parts.length - 1] || "Unknown";
  }
  return scan.source_filename || (scan.source_type === "zip" ? "ZIP Upload" : "File Upload");
}

export default function ScansPage() {
  const { t } = useTranslation();
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<Set<string>>(new Set());

  useEffect(() => {
    api
      .get("/api/scanner/scans/")
      .then((res) => setScans(res.data))
      .catch((err) => { if (err?.response?.status !== 401) console.error("Failed to fetch scans", err); })
      .finally(() => setLoading(false));
  }, []);

  function toggleSelect(id: string, e: React.MouseEvent) {
    e.preventDefault();
    e.stopPropagation();
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function deleteScan(id: string, e: React.MouseEvent) {
    e.preventDefault();
    e.stopPropagation();
    if (!confirm(t("app.scans.deleteConfirm"))) return;
    try {
      await api.delete(`/api/scanner/scans/${id}/`);
      setScans((prev) => prev.filter((s) => s.id !== id));
      setSelected((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    } catch {
      toast.error(t("app.scans.deleteError"));
    }
  }

  async function bulkDelete(ids: string[]) {
    const count = ids.length;
    if (!confirm(t("app.scans.bulkDeleteConfirm").replace("{count}", String(count)))) return;
    try {
      await api.post("/api/scanner/scans/bulk-delete/", { ids });
      toast.success(t("app.scans.bulkDeleteSuccess").replace("{count}", String(count)));
      const idSet = new Set(ids);
      setScans((prev) => prev.filter((s) => !idSet.has(s.id)));
      setSelected(new Set());
    } catch {
      toast.error(t("app.scans.deleteError"));
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-(--text)">{t("app.scans.title")}</h1>
        <Link
          href="/dashboard"
          className="inline-flex items-center gap-2 rounded-lg bg-(--accent) px-4 py-2 text-sm font-medium text-white hover:bg-(--accent-hover)"
        >
          <span className="material-symbols-outlined text-base" aria-hidden>add</span>
          {t("app.scans.newScan")}
        </Link>
      </div>

      {/* Actions bar */}
      {scans.length > 0 && (
        <div className="flex items-center gap-4 rounded-xl border border-(--border) bg-(--bg-card) px-5 py-3">
          {selected.size > 0 ? (
            <>
              <span className="text-sm text-(--text)">
                {selected.size} {t("app.scans.selected")}
              </span>
              <button
                onClick={() => bulkDelete(Array.from(selected))}
                className="inline-flex items-center gap-1.5 rounded-lg bg-red-500/20 px-3 py-1.5 text-xs font-medium text-red-400 hover:bg-red-500/30 transition-colors"
              >
                <span className="material-symbols-outlined text-sm">delete</span>
                {t("app.scans.bulkDelete")}
              </button>
              <button
                onClick={() => setSelected(new Set())}
                className="text-xs text-(--text-muted) hover:text-(--text) transition-colors"
              >
                {t("app.scans.cancelSelection")}
              </button>
            </>
          ) : (
            <button
              onClick={() => bulkDelete(scans.map((s) => s.id))}
              className="inline-flex items-center gap-1.5 rounded-lg bg-red-500/20 px-3 py-1.5 text-xs font-medium text-red-400 hover:bg-red-500/30 transition-colors"
            >
              <span className="material-symbols-outlined text-sm">delete_sweep</span>
              Delete All ({scans.length})
            </button>
          )}
        </div>
      )}

      {loading ? (
        <div className="rounded-xl border border-(--border) bg-(--bg-card) p-8 text-center">
          <span className="inline-block h-6 w-6 animate-spin rounded-full border-2 border-blue-500/30 border-t-blue-400" />
          <p className="mt-2 text-sm text-(--text-muted)">{t("app.scans.loading")}</p>
        </div>
      ) : scans.length === 0 ? (
        <div className="rounded-xl border border-(--border) bg-(--bg-card) p-8 text-center text-(--text-muted)">
          <p>{t("app.scans.noScans")}</p>
        </div>
      ) : (
        <div>
          {scans.map((scan) => {
            const name = projectName(scan);
            const isSelected = selected.has(scan.id);
            const duration =
              scan.completed_at && scan.created_at
                ? `${Math.round((new Date(scan.completed_at).getTime() - new Date(scan.created_at).getTime()) / 1000)}s`
                : null;

            return (
              <div
                key={scan.id}
                className={`mt-4 relative flex items-center gap-4 rounded-xl border bg-(--bg-card) p-5 transition-colors hover:bg-white/5 ${
                  isSelected ? "border-(--accent) bg-(--accent)/5" : "border-(--border)"
                }`}
              >
                {/* Checkbox */}
                <button
                  onClick={(e) => toggleSelect(scan.id, e)}
                  className={`flex h-5 w-5 shrink-0 items-center justify-center rounded border transition-colors ${
                    isSelected
                      ? "border-(--accent) bg-(--accent) text-white"
                      : "border-(--border) hover:border-(--text-muted)"
                  }`}
                >
                  {isSelected && (
                    <span className="material-symbols-outlined text-xs">check</span>
                  )}
                </button>

                {/* Main link area */}
                <Link
                  href={`/scans/${scan.id}`}
                  className="flex flex-1 items-center gap-4 min-w-0"
                >
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-(--accent)/20">
                    <span className="material-symbols-outlined text-(--accent)" aria-hidden>
                      {scan.source_type === "git" ? "source_notes" : scan.source_type === "zip" ? "folder_zip" : "upload_file"}
                    </span>
                  </div>

                  <div className="min-w-0 flex-1">
                    <p className="truncate font-medium text-(--text)">{name}</p>
                    <p className="mt-0.5 truncate text-xs text-(--text-muted)">
                      {scan.source_url || scan.source_type.toUpperCase()} &middot;{" "}
                      {new Date(scan.created_at).toLocaleString()}
                      {duration && <> &middot; {duration}</>}
                    </p>
                  </div>

                  <div className="hidden sm:flex shrink-0 items-center gap-4">
                    {scan.status === "completed" && (
                      <div className="hidden md:flex gap-3 text-xs">
                        {scan.critical_count > 0 && <span className="text-(--critical)">{scan.critical_count} critical</span>}
                        {scan.high_count > 0 && <span className="text-(--high)">{scan.high_count} high</span>}
                        {scan.medium_count > 0 && <span className="text-(--medium)">{scan.medium_count} med</span>}
                        {scan.total_findings === 0 && <span className="text-(--success)">{t("app.scans.noIssues")}</span>}
                      </div>
                    )}
                    {scan.status !== "completed" && scan.status !== "failed" && (
                      <div className="w-32">
                        <ScanProgressBar status={scan.status} />
                      </div>
                    )}
                    <ScanStatusBadge status={scan.status} />
                  </div>
                </Link>

                {/* Delete button */}
                <button
                  onClick={(e) => deleteScan(scan.id, e)}
                  className="shrink-0 rounded-lg p-1.5 text-(--text-muted) hover:text-red-400 hover:bg-red-500/10 transition-colors"
                  title="Delete"
                >
                  <span className="material-symbols-outlined text-lg">delete</span>
                </button>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
