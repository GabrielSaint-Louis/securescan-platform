"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useTranslation } from "@/i18n";
import api from "@/lib/api";

interface BountyMe {
  username: string;
  total_points: number;
  current_streak: number;
  streak_multiplier: number;
  level: string;
  next_level_points: number | null;
  rank: number | null;
}

const LEVEL_COLORS: Record<string, string> = {
  Rookie: "text-(--text-muted)",
  "Bug Hunter": "text-blue-400",
  Fixer: "text-green-400",
  Guardian: "text-yellow-400",
  Sentinel: "text-orange-400",
  "Elite Defender": "text-red-400",
};

export default function BountyWidget() {
  const { t } = useTranslation();
  const [data, setData] = useState<BountyMe | null>(null);

  useEffect(() => {
    api
      .get("/api/bounty/me/")
      .then((r) => setData(r.data))
      .catch(() => {});
  }, []);

  if (!data) return null;

  const levelColor = LEVEL_COLORS[data.level] || "text-(--text-muted)";

  return (
    <div className="rounded-xl border border-(--border) bg-(--bg-card) px-6 py-5">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2">
          <span className="material-symbols-outlined text-xl text-(--accent)">
            military_tech
          </span>
          <h3 className="text-sm font-semibold text-(--text)">
            {t("app.bounty.widget.title")}
          </h3>
        </div>
        <Link
          href="/leaderboard"
          className="text-xs text-(--accent) hover:underline"
        >
          {t("app.bounty.widget.viewAll")}
        </Link>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 sm:gap-4">
        {/* Level */}
        <div>
          <p className="text-xs text-(--text-muted)">{t("app.bounty.level")}</p>
          <p className={`text-sm font-bold mt-1 ${levelColor}`}>
            {data.level}
          </p>
        </div>

        {/* Points */}
        <div>
          <p className="text-xs text-(--text-muted)">
            {t("app.bounty.totalPoints")}
          </p>
          <p className="text-sm font-bold mt-1 text-(--text)">
            {data.total_points.toLocaleString()}
          </p>
        </div>

        {/* Streak */}
        <div>
          <p className="text-xs text-(--text-muted)">
            {t("app.bounty.streak")}
          </p>
          <p className="text-sm font-bold mt-1 text-(--text)">
            {data.current_streak > 0 ? (
              <>
                <span className="text-orange-400">&#128293;</span>{" "}
                {data.current_streak} {t("app.bounty.days")}
                <span className="ml-1 text-xs font-normal text-(--text-muted)">
                  (x{data.streak_multiplier.toFixed(1)})
                </span>
              </>
            ) : (
              "—"
            )}
          </p>
        </div>

        {/* Rank */}
        <div>
          <p className="text-xs text-(--text-muted)">{t("app.bounty.rank")}</p>
          <p className="text-sm font-bold mt-1 text-(--text)">
            #{data.rank ?? "—"}
          </p>
        </div>
      </div>
    </div>
  );
}
