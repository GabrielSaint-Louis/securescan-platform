"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useTranslation } from "@/i18n";
import api from "@/lib/api";

interface BountyMe {
  username: string;
  total_points: number;
}

interface LeaderboardEntry {
  username: string;
  first_name: string;
  last_name: string;
  avatar: string | null;
  total_points: number;
  level: string;
  rank: number;
}

const LEVEL_COLORS: Record<string, string> = {
  Rookie: "text-(--text-muted)",
  "Bug Hunter": "text-blue-400",
  Fixer: "text-green-400",
  Guardian: "text-yellow-400",
  Sentinel: "text-orange-400",
  "Elite Defender": "text-red-400",
};

const LEVEL_BG: Record<string, string> = {
  Rookie: "bg-gray-500/10",
  "Bug Hunter": "bg-blue-500/10",
  Fixer: "bg-green-500/10",
  Guardian: "bg-yellow-500/10",
  Sentinel: "bg-orange-500/10",
  "Elite Defender": "bg-red-500/10",
};

function displayName(entry: { first_name: string; last_name: string; username: string }) {
  const full = [entry.first_name, entry.last_name].filter(Boolean).join(" ");
  return full || entry.username;
}

export default function LeaderboardPage() {
  const { t } = useTranslation();
  const [me, setMe] = useState<BountyMe | null>(null);
  const [leaderboard, setLeaderboard] = useState<LeaderboardEntry[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.get("/api/bounty/me/"),
      api.get("/api/bounty/leaderboard/"),
    ])
      .then(([meRes, lbRes]) => {
        setMe(meRes.data);
        setLeaderboard(lbRes.data);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20">
        <div className="h-8 w-8 animate-spin rounded-full border-4 border-(--accent) border-t-transparent" />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-8">
      <div>
        <h1 className="text-xl sm:text-2xl font-bold text-(--text)">
          {t("app.bounty.leaderboard")}
        </h1>
        <p className="mt-2 text-sm text-(--text-muted)">
          {t("app.bounty.subtitle")}
        </p>
      </div>

      {/* Leaderboard */}
      {leaderboard.length === 0 ? (
        <div className="rounded-xl border border-(--border) bg-(--bg-card) p-8 text-center text-(--text-muted) text-sm">
          {t("app.bounty.noActivity")}
        </div>
      ) : (
        <div className="rounded-xl border border-(--border) bg-(--bg-card) overflow-hidden min-w-0">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[480px] sm:min-w-0 text-sm">
              <thead>
                <tr className="border-b border-(--border) text-left text-(--text-muted)">
                  <th className="py-3 pl-3 sm:pl-6 pr-4 font-medium w-12 sm:w-16">{t("app.bounty.rank")}</th>
                  <th className="py-3 pr-4 font-medium">{t("app.bounty.player")}</th>
                  <th className="py-3 pr-4 font-medium text-right">{t("app.bounty.points")}</th>
                  <th className="hidden sm:table-cell py-3 pr-3 sm:pr-6 font-medium text-right">
                    {t("app.bounty.level")}
                  </th>
                </tr>
              </thead>
              <tbody className="text-(--text)">
                {leaderboard.map((entry) => {
                  const isMe = me && entry.username === me.username;
                  const entryLevelColor = LEVEL_COLORS[entry.level] || "text-(--text-muted)";
                  const entryBg = LEVEL_BG[entry.level] || "";

                  return (
                    <Link
                      key={entry.username}
                      href={`/profile/${entry.username}`}
                      className={`table-row border-b border-(--border) transition-colors cursor-pointer ${
                        isMe
                          ? "bg-(--accent)/5 border-l-2 border-l-(--accent)"
                          : "hover:bg-white/5"
                      }`}
                    >
                      <td className="py-3 pl-3 sm:pl-6 pr-4 font-bold">
                        {entry.rank <= 3 ? (
                          <span
                            className={
                              entry.rank === 1
                                ? "text-yellow-400"
                                : entry.rank === 2
                                ? "text-gray-300"
                                : "text-orange-400"
                            }
                          >
                            {entry.rank === 1 ? "\uD83E\uDD47" : entry.rank === 2 ? "\uD83E\uDD48" : "\uD83E\uDD49"}
                          </span>
                        ) : (
                          <span className="text-(--text-muted)">#{entry.rank}</span>
                        )}
                      </td>

                      <td className="py-3 pr-4">
                        <div className="flex items-center gap-3">
                          {entry.avatar ? (
                            <img
                              src={entry.avatar}
                              alt=""
                              className="h-8 w-8 rounded-full object-cover"
                            />
                          ) : (
                            <div className="flex h-8 w-8 items-center justify-center rounded-full bg-(--border)">
                              <span className="material-symbols-outlined text-base text-(--text-muted)">
                                person
                              </span>
                            </div>
                          )}
                          <span className={`font-medium ${isMe ? "text-(--accent)" : ""}`}>
                            {displayName(entry)}
                            {isMe && (
                              <span className="ml-1.5 text-xs text-(--text-muted)">(you)</span>
                            )}
                          </span>
                        </div>
                      </td>

                      <td className="py-3 pr-4 text-right font-bold">
                        {entry.total_points.toLocaleString()}
                      </td>

                      <td className="hidden sm:table-cell py-3 pr-3 sm:pr-6 text-right">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-medium ${entryLevelColor} ${entryBg}`}
                        >
                          {entry.level}
                        </span>
                      </td>
                    </Link>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Points Reference */}
      <div className="rounded-xl border border-(--border) bg-(--bg-card) p-6">
        <h3 className="text-sm font-semibold text-(--text) mb-3">
          Points Reference
        </h3>
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3 text-xs">
          {[
            { label: "Info", pts: 1, color: "text-(--text-muted)" },
            { label: "Low", pts: 5, color: "text-blue-400" },
            { label: "Medium", pts: 10, color: "text-(--medium)" },
            { label: "High", pts: 25, color: "text-(--high)" },
            { label: "Critical", pts: 50, color: "text-(--critical)" },
          ].map((s) => (
            <div
              key={s.label}
              className="flex items-center justify-between rounded-lg border border-(--border) px-3 py-2"
            >
              <span className={`font-medium ${s.color}`}>{s.label}</span>
              <span className="font-bold text-(--text)">+{s.pts}</span>
            </div>
          ))}
        </div>
        <p className="mt-3 text-xs text-(--text-muted)">
          +2 pts per scan launched &bull; Streak multiplier: x1.1 per consecutive day (max x2.0)
        </p>
      </div>
    </div>
  );
}
