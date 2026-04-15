"use client";

import { useEffect, useState, useCallback } from "react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import { useTranslation } from "@/i18n";
import api from "@/lib/api";

interface ScorePoint {
  date: string;
  score: number;
}

interface RepoSummary {
  best_score: number;
  worst_score: number;
  avg_score: number;
  latest_score: number;
  trend: "improving" | "declining" | "stable";
  delta: number;
  total_scans: number;
}

interface ScoreHistoryData {
  repos: string[];
  series: Record<string, ScorePoint[]>;
  summary: Record<string, RepoSummary>;
}

const COLORS = ["#3b82f6", "#8b5cf6", "#10b981", "#f59e0b", "#ef4444", "#ec4899", "#06b6d4", "#84cc16"];

const TREND_CONFIG = {
  improving: { icon: "trending_up", color: "text-green-400", bg: "bg-green-500/10" },
  declining: { icon: "trending_down", color: "text-red-400", bg: "bg-red-500/10" },
  stable: { icon: "trending_flat", color: "text-blue-400", bg: "bg-blue-500/10" },
};

export default function TrendsPage() {
  const { t } = useTranslation();
  const [data, setData] = useState<ScoreHistoryData | null>(null);
  const [loading, setLoading] = useState(true);
  const [mounted, setMounted] = useState(false);
  const [days, setDays] = useState(90);
  const [granularity, setGranularity] = useState<"day" | "week">("day");

  useEffect(() => setMounted(true), []);

  const fetchData = useCallback(async () => {
    setLoading(true);
    try {
      const { data: res } = await api.get(`/api/scanner/score-history/?days=${days}&granularity=${granularity}`);
      setData(res);
    } catch {
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [days, granularity]);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  // Build unified chart data (merge all repos into one array by date)
  // Build chart data: collect all timestamps, sort, and create one row per timestamp
  const chartData = (() => {
    if (!data) return [];
    // Collect all data points with their timestamps
    const allPoints: { date: string; repo: string; score: number }[] = [];
    for (const [repo, points] of Object.entries(data.series)) {
      for (const p of points) {
        allPoints.push({ date: p.date, repo, score: p.score });
      }
    }
    allPoints.sort((a, b) => a.date.localeCompare(b.date));

    // Build rows — each unique timestamp gets a row, carry forward last known score per repo
    const lastKnown: Record<string, number> = {};
    const rows: Record<string, string | number | null>[] = [];
    const seenDates = new Set<string>();

    for (const pt of allPoints) {
      lastKnown[pt.repo] = pt.score;
      const label = pt.date.replace("T", " ");
      if (!seenDates.has(pt.date)) {
        seenDates.add(pt.date);
        const row: Record<string, string | number | null> = { date: label };
        for (const r of data.repos) {
          row[r] = lastKnown[r] ?? null;
        }
        rows.push(row);
      } else {
        const lastRow = rows[rows.length - 1];
        lastRow[pt.repo] = pt.score;
      }
    }
    return rows;
  })();

  if (loading) {
    return (
      <div className="flex h-full items-center justify-center">
        <span className="material-symbols-outlined animate-spin text-3xl text-(--text-muted)">progress_activity</span>
      </div>
    );
  }

  const hasData = data && data.repos.length > 0;

  return (
    <div className="mx-auto max-w-5xl p-6">
      {/* Header */}
      <div className="mb-6 flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-(--text)">{t("app.trends.title")}</h1>
          <p className="mt-1 text-sm text-(--text-muted)">{t("app.trends.subtitle")}</p>
        </div>

        <div className="flex items-center gap-3">
          {/* Granularity toggle */}
          <div className="flex gap-1 rounded-lg border border-(--border) p-0.5">
            {(["day", "week"] as const).map((g) => (
              <button
                key={g}
                type="button"
                onClick={() => setGranularity(g)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  granularity === g ? "bg-(--accent) text-white" : "text-(--text-muted) hover:text-(--text)"
                }`}
              >
                {g === "day" ? t("app.trends.daily") : t("app.trends.weekly")}
              </button>
            ))}
          </div>

          {/* Date range */}
          <select
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
            className="rounded-lg border border-(--border) bg-(--bg-card) px-3 py-1.5 text-xs text-(--text) outline-none"
          >
            <option value={30}>30 {t("app.trends.days")}</option>
            <option value={60}>60 {t("app.trends.days")}</option>
            <option value={90}>90 {t("app.trends.days")}</option>
            <option value={180}>180 {t("app.trends.days")}</option>
          </select>
        </div>
      </div>

      {!hasData ? (
        <div className="mt-8 rounded-xl border border-(--border) bg-(--bg-card) p-16 text-center">
          <span className="material-symbols-outlined text-5xl text-(--text-muted)">trending_up</span>
          <p className="mt-4 text-(--text-muted)">{t("app.trends.noData")}</p>
        </div>
      ) : (
        <>
          {/* Summary cards */}
          <div className="mb-6 sm:mb-8 grid gap-3 sm:gap-4 grid-cols-1 sm:grid-cols-2 lg:grid-cols-3">
            {data.repos.map((repo, i) => {
              const s = data.summary[repo];
              const tc = TREND_CONFIG[s.trend];
              return (
                <div key={repo} className="rounded-xl border border-(--border) bg-(--bg-card) p-5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2 min-w-0">
                      <div className="h-3 w-3 rounded-full shrink-0" style={{ backgroundColor: COLORS[i % COLORS.length] }} />
                      <span className="text-sm font-medium text-(--text) truncate">{repo}</span>
                    </div>
                    <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${tc.bg} ${tc.color}`}>
                      <span className="material-symbols-outlined text-sm">{tc.icon}</span>
                      {s.delta >= 0 ? "+" : ""}{s.delta}
                    </span>
                  </div>

                  <div className="mt-4 flex items-baseline gap-2">
                    <span className="text-3xl font-bold text-(--text)">{s.latest_score.toFixed(0)}</span>
                    <span className="text-sm text-(--text-muted)">/100</span>
                  </div>

                  <div className="mt-3 grid grid-cols-3 gap-2 text-center">
                    <div>
                      <p className="text-xs text-(--text-muted)">{t("app.trends.best")}</p>
                      <p className="text-sm font-semibold text-green-400">{s.best_score.toFixed(0)}</p>
                    </div>
                    <div>
                      <p className="text-xs text-(--text-muted)">{t("app.trends.worst")}</p>
                      <p className="text-sm font-semibold text-red-400">{s.worst_score.toFixed(0)}</p>
                    </div>
                    <div>
                      <p className="text-xs text-(--text-muted)">{t("app.trends.scans")}</p>
                      <p className="text-sm font-semibold text-(--text)">{s.total_scans}</p>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Chart */}
          <div className="rounded-xl border border-(--border) bg-(--bg-card) p-6">
            <h2 className="mb-6 text-lg font-semibold text-(--text)">{t("app.trends.chartTitle")}</h2>
            {mounted ? (
              <div className="h-[250px] sm:h-[350px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={chartData} margin={{ top: 5, right: 20, left: 0, bottom: 5 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                    <XAxis dataKey="date" stroke="var(--text-muted)" fontSize={11} />
                    <YAxis domain={[0, 100]} stroke="var(--text-muted)" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        background: "var(--bg-card)",
                        border: "1px solid var(--border)",
                        borderRadius: "8px",
                      }}
                    />
                    <Legend />
                    {data.repos.map((repo, i) => (
                      <Line
                        key={repo}
                        type="monotone"
                        dataKey={repo}
                        name={repo}
                        stroke={COLORS[i % COLORS.length]}
                        strokeWidth={2}
                        dot={{ r: 3 }}
                        activeDot={{ r: 5 }}
                        connectNulls
                      />
                    ))}
                  </LineChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="h-[250px] sm:h-[350px] w-full animate-pulse rounded bg-(--border)/20" />
            )}
          </div>

          {/* Comparison table */}
          <div className="mt-8 overflow-hidden rounded-xl border border-(--border)">
            <table className="w-full">
              <thead className="bg-(--bg-card)">
                <tr>
                  <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.trends.repository")}</th>
                  <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.trends.latest")}</th>
                  <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.trends.best")}</th>
                  <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.trends.worst")}</th>
                  <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.trends.average")}</th>
                  <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.trends.trend")}</th>
                  <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.trends.scans")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-(--border)">
                {data.repos.map((repo, i) => {
                  const s = data.summary[repo];
                  const tc = TREND_CONFIG[s.trend];
                  return (
                    <tr key={repo} className="bg-(--bg) hover:bg-(--bg-card) transition-colors">
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <div className="h-2.5 w-2.5 rounded-full shrink-0" style={{ backgroundColor: COLORS[i % COLORS.length] }} />
                          <span className="text-sm font-medium text-(--text)">{repo}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 text-sm font-semibold text-(--text)">{s.latest_score.toFixed(0)}</td>
                      <td className="px-4 py-3 text-sm text-green-400">{s.best_score.toFixed(0)}</td>
                      <td className="px-4 py-3 text-sm text-red-400">{s.worst_score.toFixed(0)}</td>
                      <td className="px-4 py-3 text-sm text-(--text-muted)">{s.avg_score.toFixed(0)}</td>
                      <td className="px-4 py-3">
                        <span className={`inline-flex items-center gap-1 text-xs font-medium ${tc.color}`}>
                          <span className="material-symbols-outlined text-sm">{tc.icon}</span>
                          {s.delta >= 0 ? "+" : ""}{s.delta}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-sm text-(--text-muted)">{s.total_scans}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
