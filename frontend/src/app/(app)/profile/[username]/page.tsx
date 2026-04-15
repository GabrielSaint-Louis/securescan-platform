"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { useTranslation } from "@/i18n";
import api from "@/lib/api";

interface PublicProfile {
  username: string;
  name: string;
  last_name: string;
  avatar_url: string | null;
  bio: string;
  date_joined: string;
  bounty: {
    total_points: number;
    level: string;
    level_index: number;
    next_level_points: number | null;
    current_streak: number;
    streak_multiplier: number;
    rank: number;
  };
  stats: {
    total_scans: number;
    total_findings: number;
    total_fixes: number;
    severity: {
      critical: number;
      high: number;
      medium: number;
      low: number;
      info: number;
    };
  };
  recent_activity: {
    event_type: string;
    final_points: number;
    created_at: string;
  }[];
}

const LEVEL_THRESHOLDS = [
  { pts: 0, name: "Rookie" },
  { pts: 100, name: "Bug Hunter" },
  { pts: 300, name: "Fixer" },
  { pts: 750, name: "Guardian" },
  { pts: 1500, name: "Sentinel" },
  { pts: 3000, name: "Elite Defender" },
];

const LEVEL_ICONS: Record<string, string> = {
  Rookie: "shield",
  "Bug Hunter": "bug_report",
  Fixer: "build",
  Guardian: "verified_user",
  Sentinel: "security",
  "Elite Defender": "local_fire_department",
};

const LEVEL_GLOW: Record<string, string> = {
  Rookie: "from-gray-500/20 to-gray-600/5",
  "Bug Hunter": "from-blue-500/20 to-blue-600/5",
  Fixer: "from-green-500/20 to-green-600/5",
  Guardian: "from-yellow-500/20 to-yellow-600/5",
  Sentinel: "from-orange-500/20 to-orange-600/5",
  "Elite Defender": "from-red-500/20 to-red-600/5",
};

const LEVEL_ACCENT: Record<string, string> = {
  Rookie: "text-gray-400 border-gray-500/30",
  "Bug Hunter": "text-blue-400 border-blue-500/30",
  Fixer: "text-green-400 border-green-500/30",
  Guardian: "text-yellow-400 border-yellow-500/30",
  Sentinel: "text-orange-400 border-orange-500/30",
  "Elite Defender": "text-red-400 border-red-500/30",
};

const LEVEL_RING: Record<string, string> = {
  Rookie: "stroke-gray-500",
  "Bug Hunter": "stroke-blue-500",
  Fixer: "stroke-green-500",
  Guardian: "stroke-yellow-500",
  Sentinel: "stroke-orange-500",
  "Elite Defender": "stroke-red-500",
};

const LEVEL_NODE_BG: Record<string, string> = {
  Rookie: "bg-gray-500/20",
  "Bug Hunter": "bg-blue-500/20",
  Fixer: "bg-green-500/20",
  Guardian: "bg-yellow-500/20",
  Sentinel: "bg-orange-500/20",
  "Elite Defender": "bg-red-500/20",
};

const LEVEL_CONNECTOR: Record<string, string> = {
  Rookie: "bg-gray-500/40",
  "Bug Hunter": "bg-blue-500/40",
  Fixer: "bg-green-500/40",
  Guardian: "bg-yellow-500/40",
  Sentinel: "bg-orange-500/40",
  "Elite Defender": "bg-red-500/40",
};

const SEVERITY_COLORS: Record<string, { bar: string; text: string }> = {
  critical: { bar: "bg-red-500", text: "text-red-400" },
  high: { bar: "bg-orange-500", text: "text-orange-400" },
  medium: { bar: "bg-yellow-500", text: "text-yellow-400" },
  low: { bar: "bg-blue-500", text: "text-blue-400" },
  info: { bar: "bg-gray-500", text: "text-gray-400" },
};

function XpRing({ progress, level, levelAccent, levelRing }: {
  progress: number;
  level: string;
  levelAccent: string;
  levelRing: string;
}) {
  const radius = 58;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (progress / 100) * circumference;

  return (
    <div className="relative flex items-center justify-center">
      <svg width="140" height="140" className="transform -rotate-90">
        <circle cx="70" cy="70" r={radius} fill="none" stroke="currentColor" className="text-white/5" strokeWidth="8" />
        <circle cx="70" cy="70" r={radius} fill="none" className={levelRing} strokeWidth="8" strokeLinecap="round"
          strokeDasharray={circumference} strokeDashoffset={offset} style={{ transition: "stroke-dashoffset 1s ease-out" }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={`material-symbols-outlined text-3xl ${levelAccent.split(" ")[0]}`}>
          {LEVEL_ICONS[level] || "shield"}
        </span>
        <span className={`text-[10px] font-bold mt-1 ${levelAccent.split(" ")[0]}`}>
          {level.toUpperCase()}
        </span>
      </div>
    </div>
  );
}

export default function ProfilePage() {
  const { t } = useTranslation();
  const params = useParams();
  const username = params.username as string;
  const [profile, setProfile] = useState<PublicProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [notFound, setNotFound] = useState(false);
  const [isMe, setIsMe] = useState(false);

  useEffect(() => {
    Promise.all([
      api.get(`/api/accounts/profile/${username}/`),
      api.get("/api/accounts/me/"),
    ])
      .then(([profileRes, meRes]) => {
        setProfile(profileRes.data);
        setIsMe(meRes.data.username === username);
      })
      .catch((err) => {
        if (err?.response?.status === 404) setNotFound(true);
      })
      .finally(() => setLoading(false));
  }, [username]);

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20">
        <div className="h-8 w-8 animate-spin rounded-full border-4 border-(--accent) border-t-transparent" />
      </div>
    );
  }

  if (notFound || !profile) {
    return (
      <div className="flex flex-col items-center justify-center py-20 gap-4">
        <span className="material-symbols-outlined text-5xl text-(--text-muted)">person_off</span>
        <p className="text-(--text-muted)">User not found</p>
        <Link href="/leaderboard" className="text-sm text-(--accent) hover:underline">Back to Leaderboard</Link>
      </div>
    );
  }

  const b = profile.bounty;
  const s = profile.stats;
  const levelAccent = LEVEL_ACCENT[b.level] || "text-gray-400 border-gray-500/30";
  const levelGlow = LEVEL_GLOW[b.level] || "from-gray-500/20 to-gray-600/5";
  const levelRing = LEVEL_RING[b.level] || "stroke-gray-500";
  const displayName = [profile.name, profile.last_name].filter(Boolean).join(" ") || profile.username;

  const currentThreshold = LEVEL_THRESHOLDS.reduce(
    (prev, curr) => (b.total_points >= curr.pts ? curr : prev),
    LEVEL_THRESHOLDS[0]
  );
  const nextLevel = b.next_level_points;
  const nextLevelName = LEVEL_THRESHOLDS.find((l) => l.pts === nextLevel)?.name;
  const range = nextLevel ? nextLevel - currentThreshold.pts : 0;
  const progress = nextLevel && range > 0
    ? Math.min(100, Math.round(((b.total_points - currentThreshold.pts) / range) * 100))
    : 100;

  const severityEntries = Object.entries(s.severity).filter(([, v]) => v > 0);
  const maxSeverity = Math.max(...Object.values(s.severity), 1);

  return (
    <div className="mt-6 mb-16 sm:mt-10">

      {/* ── Hero Banner ── */}
      <div className="mb-6 sm:mb-8 relative rounded-2xl border border-(--border) bg-(--bg-card) overflow-hidden">
        <div className={`absolute inset-0 bg-gradient-to-br ${levelGlow} pointer-events-none`} />
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top_right,_var(--tw-gradient-stops))] from-white/[0.03] to-transparent pointer-events-none" />

        <div className="relative p-5 sm:p-8">
          {/* Mobile: stack | Desktop: row */}
          <div className="flex flex-col sm:flex-row sm:items-start gap-5 sm:gap-6">
            {/* Avatar */}
            <div className="relative shrink-0 self-center sm:self-start">
              {profile.avatar_url ? (
                <img src={profile.avatar_url} alt="" className="h-20 w-20 sm:h-24 sm:w-24 rounded-2xl object-cover ring-2 ring-white/10 shadow-2xl" />
              ) : (
                <div className="flex h-20 w-20 sm:h-24 sm:w-24 items-center justify-center rounded-2xl bg-white/5 ring-2 ring-white/10 shadow-2xl">
                  <span className="material-symbols-outlined text-3xl sm:text-4xl text-(--text-muted)">person</span>
                </div>
              )}
              <div className="absolute -bottom-2 -right-2 flex h-7 w-7 sm:h-8 sm:w-8 items-center justify-center rounded-full bg-(--bg-card) border-2 border-(--border) text-[10px] sm:text-xs font-bold text-(--accent)">
                #{b.rank}
              </div>
            </div>

            {/* Name block */}
            <div className="flex-1 min-w-0 text-center sm:text-left">
              <h1 className="text-xl sm:text-2xl font-bold text-(--text) truncate leading-tight mb-1">{displayName}</h1>
              <p className="text-sm text-(--text-muted) mb-4">@{profile.username}</p>
              {profile.bio && (
                <p className="text-sm text-(--text)/80 leading-relaxed max-w-lg mb-4">{profile.bio}</p>
              )}
              <div className="flex items-center justify-center sm:justify-start flex-wrap gap-x-4 gap-y-1 text-xs text-(--text-muted) mb-3">
                <span className="flex items-center gap-1">
                  <span className="material-symbols-outlined text-sm">calendar_month</span>
                  Joined {new Date(profile.date_joined).toLocaleDateString()}
                </span>
                <span className="flex items-center gap-1">
                  <span className="material-symbols-outlined text-sm">scan</span>
                  {s.total_scans} scans
                </span>
                <span className="flex items-center gap-1">
                  <span className="material-symbols-outlined text-sm">bug_report</span>
                  {s.total_findings} findings
                </span>
              </div>
              {isMe && (
                <Link href="/settings" className="inline-flex items-center gap-1 rounded-lg border border-(--border) px-2.5 py-1 text-xs font-medium text-(--text-muted) hover:text-(--text) hover:bg-white/5 transition-colors">
                  <span className="material-symbols-outlined text-sm">edit</span>
                  Edit Profile
                </Link>
              )}
            </div>

            {/* XP Ring */}
            <div className="shrink-0 flex flex-col items-center gap-2 self-center sm:self-start">
              <XpRing progress={progress} level={b.level} levelAccent={levelAccent} levelRing={levelRing} />
              {nextLevelName && (
                <p className="text-[10px] text-(--text-muted) text-center">
                  {b.total_points.toLocaleString()} / {nextLevel!.toLocaleString()} XP
                </p>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* ── Stats Row ── */}
      <div className="mt-6 mb-6 sm:mt-8 sm:mb-8 grid grid-cols-2 md:grid-cols-4 gap-3 sm:gap-5">
        {[
          { icon: "emoji_events", value: b.total_points.toLocaleString(), label: t("app.bounty.totalPoints"), accent: "text-(--accent)" },
          { icon: "local_fire_department", value: b.current_streak > 0 ? `${b.current_streak} days` : "0", label: t("app.bounty.streak"), accent: "text-orange-400" },
          { icon: "speed", value: `x${b.streak_multiplier.toFixed(1)}`, label: t("app.bounty.multiplier"), accent: "text-purple-400" },
          { icon: "handyman", value: s.total_fixes.toLocaleString(), label: "Fixes Generated", accent: "text-emerald-400" },
        ].map((stat) => (
          <div key={stat.label} className="rounded-xl border border-(--border) bg-(--bg-card) p-4 sm:p-5 hover:border-white/10 transition-colors">
            <div className="flex items-center gap-2 sm:gap-3">
              <div className="flex h-8 w-8 sm:h-10 sm:w-10 items-center justify-center rounded-lg bg-white/5">
                <span className={`material-symbols-outlined text-lg sm:text-xl ${stat.accent}`}>{stat.icon}</span>
              </div>
              <div className="min-w-0">
                <p className="text-lg sm:text-xl font-bold text-(--text) leading-tight truncate">{stat.value}</p>
                <p className="text-[10px] sm:text-[11px] text-(--text-muted) truncate">{stat.label}</p>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* ── Vulnerability + Activity ── */}
      <div className="mt-6 mb-6 sm:mt-8 sm:mb-8 grid grid-cols-1 md:grid-cols-2 gap-4 sm:gap-8">
        {/* Vulnerability Breakdown */}
        <div className="rounded-xl border border-(--border) bg-(--bg-card) p-5 sm:p-7">
          <h2 className="text-sm font-semibold text-(--text) mb-4 sm:mb-5 flex items-center gap-2">
            <span className="material-symbols-outlined text-base text-(--accent)">shield</span>
            Vulnerability Breakdown
          </h2>
          {severityEntries.length === 0 ? (
            <p className="text-sm text-(--text-muted) text-center py-6">No vulnerabilities found yet</p>
          ) : (
            <div>
              {(["critical", "high", "medium", "low", "info"] as const).map((sev) => {
                const count = s.severity[sev];
                if (count === 0) return null;
                const pct = Math.round((count / maxSeverity) * 100);
                const colors = SEVERITY_COLORS[sev];
                return (
                  <div key={sev} className="mb-4 sm:mb-5">
                    <div className="flex items-center justify-between mb-1 sm:mb-2">
                      <span className={`text-xs font-semibold uppercase tracking-wide ${colors.text}`}>{sev}</span>
                      <span className="text-xs font-mono text-(--text-muted)">{count}</span>
                    </div>
                    <div className="h-2 rounded-full bg-white/5 overflow-hidden">
                      <div className={`h-full rounded-full ${colors.bar} transition-all duration-700`} style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Recent Activity */}
        <div className="rounded-xl border border-(--border) bg-(--bg-card) p-5 sm:p-7">
          <h2 className="text-sm font-semibold text-(--text) mb-4 sm:mb-5 flex items-center gap-2">
            <span className="material-symbols-outlined text-base text-(--accent)">timeline</span>
            Recent Activity
          </h2>
          {profile.recent_activity.length === 0 ? (
            <p className="text-sm text-(--text-muted) text-center py-6">No activity yet</p>
          ) : (
            <div className="space-y-1">
              {profile.recent_activity.map((act, i) => {
                const isFix = act.event_type === "fix";
                return (
                  <div key={i} className="flex items-center gap-3 rounded-lg px-2 sm:px-3 py-2 hover:bg-white/[0.02] transition-colors">
                    <div className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full ${isFix ? "bg-emerald-500/10" : "bg-blue-500/10"}`}>
                      <span className={`material-symbols-outlined text-sm ${isFix ? "text-emerald-400" : "text-blue-400"}`}>
                        {isFix ? "build" : "radar"}
                      </span>
                    </div>
                    <div className="flex-1 min-w-0">
                      <p className="text-xs text-(--text)">{isFix ? "Fix generated" : "Scan launched"}</p>
                      <p className="text-[10px] text-(--text-muted)">
                        {new Date(act.created_at).toLocaleDateString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                      </p>
                    </div>
                    <span className={`text-xs font-bold shrink-0 ${isFix ? "text-emerald-400" : "text-blue-400"}`}>+{act.final_points}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* ── Level Roadmap ── */}
      <div className="mt-6 mb-6 sm:mt-8 sm:mb-8 rounded-xl border border-(--border) bg-(--bg-card) p-5 sm:p-7">
        <h2 className="text-sm font-semibold text-(--text) mb-5 sm:mb-6 flex items-center gap-2">
          <span className="material-symbols-outlined text-base text-(--accent)">route</span>
          Level Roadmap
        </h2>

        {/* Mobile: 2x3 grid | Desktop: horizontal row */}
        <div className="hidden sm:flex items-center justify-center gap-1 mx-auto max-w-2xl">
          {LEVEL_THRESHOLDS.map((lvl, i) => {
            const isReached = b.total_points >= lvl.pts;
            const isCurrent = lvl.name === b.level;
            const accent = LEVEL_ACCENT[lvl.name] || "text-gray-400 border-gray-500/30";
            const accentColor = accent.split(" ")[0];
            const nodeBg = LEVEL_NODE_BG[lvl.name] || "bg-gray-500/20";
            const connectorColor = LEVEL_CONNECTOR[lvl.name] || "bg-gray-500/40";
            return (
              <div key={lvl.name} className="flex items-center flex-1">
                <div className="flex flex-col items-center">
                  <div className={`flex h-9 w-9 items-center justify-center rounded-full border-2 transition-all ${
                    isCurrent ? `${accent} ${nodeBg} scale-110 shadow-lg` : isReached ? `${accent} ${nodeBg}` : "border-white/10 text-(--text-muted)"
                  }`}>
                    <span className={`material-symbols-outlined text-base ${isCurrent || isReached ? accentColor : ""}`}>{LEVEL_ICONS[lvl.name] || "shield"}</span>
                  </div>
                  <span className={`text-[9px] mt-1.5 font-semibold text-center leading-tight ${accentColor}`}>{lvl.name}</span>
                  <span className={`text-[8px] ${isCurrent ? "text-(--text-muted)" : "text-(--text-muted)/40"}`}>{lvl.pts > 0 ? `${lvl.pts} XP` : ""}</span>
                </div>
                {i < LEVEL_THRESHOLDS.length - 1 && (
                  <div className="flex-1 h-0.5 mx-1 rounded-full overflow-hidden bg-white/5">
                    {isReached && b.total_points >= (LEVEL_THRESHOLDS[i + 1]?.pts ?? Infinity) && <div className={`h-full w-full ${connectorColor}`} />}
                    {isCurrent && nextLevel && <div className={`h-full ${connectorColor} transition-all duration-700`} style={{ width: `${progress}%` }} />}
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Mobile grid */}
        <div className="grid grid-cols-3 gap-3 sm:hidden">
          {LEVEL_THRESHOLDS.map((lvl) => {
            const isReached = b.total_points >= lvl.pts;
            const isCurrent = lvl.name === b.level;
            const accent = LEVEL_ACCENT[lvl.name] || "text-gray-400 border-gray-500/30";
            const accentColor = accent.split(" ")[0];
            const nodeBg = LEVEL_NODE_BG[lvl.name] || "bg-gray-500/20";
            return (
              <div key={lvl.name} className="flex flex-col items-center gap-1">
                <div className={`flex h-10 w-10 items-center justify-center rounded-full border-2 transition-all ${
                  isCurrent ? `${accent} ${nodeBg} scale-110 shadow-lg` : isReached ? `${accent} ${nodeBg}` : "border-white/10 text-(--text-muted)"
                }`}>
                  <span className={`material-symbols-outlined text-lg ${isCurrent || isReached ? accentColor : ""}`}>{LEVEL_ICONS[lvl.name] || "shield"}</span>
                </div>
                <span className={`text-[9px] font-semibold text-center leading-tight ${accentColor}`}>{lvl.name}</span>
                <span className={`text-[8px] ${isCurrent ? "text-(--text-muted)" : "text-(--text-muted)/40"}`}>{lvl.pts > 0 ? `${lvl.pts} XP` : ""}</span>
              </div>
            );
          })}
        </div>

        {nextLevel && (
          <p className="mt-4 text-center text-xs text-(--text-muted)">
            <span className="font-semibold text-(--text)">{(nextLevel - b.total_points).toLocaleString()}</span> XP to{" "}
            <span className={LEVEL_ACCENT[nextLevelName || ""]?.split(" ")[0] || ""}>{nextLevelName}</span>
          </p>
        )}
      </div>
    </div>
  );
}
