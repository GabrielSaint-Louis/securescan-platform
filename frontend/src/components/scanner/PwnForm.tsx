"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { AnimatePresence, motion } from "motion/react";
import { useTranslation } from "@/i18n";
import { usePwnProgress, type PwnProgress } from "@/hooks/usePwnProgress";

const PHASES = ["recon", "ssl", "nuclei", "dast", "aggregate"] as const;

const PHASE_ICONS: Record<string, { icon: string; label: string }> = {
  recon: { icon: "travel_explore", label: "Recon" },
  ssl: { icon: "lock", label: "SSL/TLS" },
  nuclei: { icon: "bug_report", label: "Nuclei" },
  dast: { icon: "web", label: "DAST" },
  aggregate: { icon: "assessment", label: "Results" },
};

export default function PwnForm() {
  const { t } = useTranslation();
  const router = useRouter();
  const { state, startPwn, reset } = usePwnProgress();
  const [url, setUrl] = useState("");
  const [error, setError] = useState("");
  const [focused, setFocused] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");

    const trimmed = url.trim();
    if (!trimmed) {
      setError(t("app.pwn.errorUrl"));
      return;
    }

    try {
      new URL(trimmed);
    } catch {
      setError(t("app.pwn.errorUrl"));
      return;
    }

    try {
      await startPwn(trimmed);
    } catch (err: unknown) {
      if (err && typeof err === "object" && "response" in err) {
        const axiosErr = err as {
          response?: { status?: number; data?: Record<string, unknown> };
        };
        const res = axiosErr.response;
        if (res?.status === 401) {
          setError("You must be logged in to launch a pentest.");
          return;
        }
        // Display the actual backend validation error
        const data = res?.data;
        if (data) {
          const msg =
            (typeof data.source_url === "string" && data.source_url) ||
            (Array.isArray(data.source_url) && data.source_url[0]) ||
            (typeof data.detail === "string" && data.detail) ||
            null;
          if (msg) {
            setError(String(msg));
            return;
          }
        }
      }
      setError(t("app.pwn.errorUrl"));
    }
  };

  return (
    <section className="rounded-xl border border-(--border) bg-(--bg-card) p-8">
      {/* Header */}
      <div className="mb-6 flex items-start gap-4">
        <div className="flex-1">
          <h2 className="text-lg font-semibold text-(--text)">{t("app.pwn.title")}</h2>
          <p className="mt-1 text-sm text-(--text-muted)">{t("app.pwn.subtitle")}</p>
        </div>
      </div>

      <AnimatePresence mode="wait">
        {/* IDLE */}
        {state.status === "idle" && (
          <motion.form
            key="idle"
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -12 }}
            transition={{ duration: 0.3 }}
            onSubmit={handleSubmit}
            className="space-y-4"
          >
            {/* Terminal-style input */}
            <div className={`relative overflow-hidden rounded-lg border transition-all duration-200 ${
              focused
                ? "border-(--accent)/50 ring-1 ring-(--accent)/25"
                : "border-(--border)"
            }`}>
              <div className="flex items-center gap-3 px-4 py-1.5 border-b border-(--border) bg-(--bg-main)">
                <div className="flex gap-1.5">
                  <div className="h-2.5 w-2.5 rounded-full bg-red-500/50" />
                  <div className="h-2.5 w-2.5 rounded-full bg-yellow-500/50" />
                  <div className="h-2.5 w-2.5 rounded-full bg-green-500/50" />
                </div>
                <span className="text-[11px] text-(--text-muted) font-mono">securescan ~ pentest</span>
              </div>
              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 p-4 bg-(--bg-main)">
                <div className="flex items-center gap-3 flex-1 min-w-0">
                  <span className="text-sm font-mono text-(--accent) select-none">$</span>
                  <input
                    type="text"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    onFocus={() => setFocused(true)}
                    onBlur={() => setFocused(false)}
                    placeholder="https://target.com"
                    className="flex-1 min-w-0 bg-transparent text-sm font-mono text-(--text) placeholder:text-(--text-muted) outline-none"
                  />
                </div>
                <button
                  type="submit"
                  className="flex items-center justify-center gap-2 rounded-lg bg-(--accent) px-5 py-2 text-sm font-medium text-white transition-colors hover:bg-(--accent-hover) active:scale-[0.97] shrink-0"
                >
                  <span className="material-symbols-outlined text-base">rocket_launch</span>
                  {t("app.pwn.launch")}
                </button>
              </div>
            </div>

            {error && (
              <motion.p
                initial={{ opacity: 0, x: -10 }}
                animate={{ opacity: 1, x: 0 }}
                className="flex items-center gap-1.5 text-xs text-red-400"
              >
                <span className="material-symbols-outlined text-sm">error</span>
                {error}
              </motion.p>
            )}

            {/* Info bar */}
            <div className="mt-3 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 rounded-lg bg-(--bg-main) px-4 py-2.5 border border-(--border)">
              <p className="text-[11px] text-(--text-muted)">{t("app.pwn.disclaimer")}</p>
              <div className="flex items-center gap-3">
                {["Nuclei", "SSLyze", "DAST"].map((tool) => (
                  <span key={tool} className="text-[10px] font-mono text-(--text-muted)/60">{tool}</span>
                ))}
              </div>
            </div>
          </motion.form>
        )}

        {/* RUNNING */}
        {state.status === "running" && (
          <motion.div
            key="running"
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -12 }}
            transition={{ duration: 0.3 }}
            className="space-y-6"
          >
            <ProgressDisplay progress={state.progress} />
            <PhaseTimeline currentPhase={state.progress.phase} />

            {/* Status bar */}
            <div className="mt-4 flex items-center justify-between rounded-lg bg-(--bg-main) px-4 py-3 border border-(--border)">
              <div className="flex items-center gap-2">
                <motion.div
                  className="h-2 w-2 rounded-full bg-(--accent)"
                  animate={{ opacity: [1, 0.3, 1] }}
                  transition={{ duration: 1, repeat: Infinity }}
                />
                <p className="text-xs text-(--text-muted) font-mono">
                  {state.progress.message}
                </p>
              </div>
              <div className="flex items-center gap-4">
                {state.progress.findings_so_far > 0 && (
                  <span className="text-xs font-semibold text-(--text)">
                    {state.progress.findings_so_far} findings
                  </span>
                )}
                <button
                  onClick={reset}
                  className="text-[11px] text-(--text-muted) hover:text-(--text) transition-colors font-mono"
                >
                  [cancel]
                </button>
              </div>
            </div>

            <p className="mt-2 text-xs text-(--text-muted) text-center">
              {t("app.pwn.canNavigate")}
            </p>
          </motion.div>
        )}

        {/* COMPLETED */}
        {state.status === "completed" && (
          <motion.div
            key="completed"
            initial={{ opacity: 0, scale: 0.95 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.4, type: "spring" }}
            className="space-y-5"
          >
            <div className="mb-4 rounded-lg bg-(--success)/10 border border-(--success)/20 p-5">
              <div className="flex items-center gap-4">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-(--success)/15">
                  <span className="material-symbols-outlined text-2xl text-(--success)">
                    verified
                  </span>
                </div>
                <div>
                  <p className="text-lg font-semibold text-(--success)">
                    {t("app.pwn.complete")}
                  </p>
                  <p className="text-sm text-(--text-muted)">
                    <span className="font-semibold text-(--text)">{state.totalFindings}</span> vulnerabilities detected
                  </p>
                </div>
              </div>
            </div>

            <div className="flex gap-3">
              <button
                onClick={() => router.push(`/scans/${state.scanId}`)}
                className="flex-1 flex items-center justify-center gap-2 rounded-lg bg-(--accent) py-2.5 text-sm font-medium text-white transition-colors hover:bg-(--accent-hover)"
              >
                <span className="material-symbols-outlined text-base">visibility</span>
                {t("app.pwn.viewResults")}
              </button>
              <button
                onClick={reset}
                className="rounded-lg border border-(--border) px-5 py-2.5 text-sm font-medium text-(--text-muted) transition-colors hover:bg-(--bg-main) hover:text-(--text)"
              >
                New
              </button>
            </div>
          </motion.div>
        )}

        {/* FAILED */}
        {state.status === "failed" && (
          <motion.div
            key="failed"
            initial={{ opacity: 0, scale: 0.95 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.3 }}
            className="space-y-4"
          >
            <div className="flex items-start gap-3 rounded-lg border border-red-800 bg-red-900/20 p-4">
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-red-500/15">
                <span className="material-symbols-outlined text-xl text-red-400">error</span>
              </div>
              <div>
                <p className="font-semibold text-red-400">Scan Failed</p>
                <p className="mt-0.5 text-sm text-(--text-muted)">{state.error}</p>
              </div>
            </div>
            <button
              onClick={reset}
              className="w-full rounded-lg border border-(--border) py-2.5 text-sm font-medium text-(--text-muted) transition-colors hover:bg-(--bg-main) hover:text-(--text)"
            >
              Try Again
            </button>
          </motion.div>
        )}
      </AnimatePresence>
    </section>
  );
}

/* ---- Sub-components ---- */

function formatEta(seconds: number | null): string | null {
  if (seconds === null || seconds <= 0) return null;
  if (seconds < 60) return `~${seconds}s`;
  const min = Math.floor(seconds / 60);
  const sec = seconds % 60;
  return sec > 0 ? `~${min}m ${sec}s` : `~${min}m`;
}

function ProgressDisplay({ progress }: { progress: PwnProgress }) {
  const eta = formatEta(progress.etaSeconds);

  return (
    <div className="space-y-4">
      <div className="flex items-end justify-between">
        <div className="flex items-baseline gap-2">
          <span className="text-4xl font-black tracking-tight text-(--text)">
            {progress.percent}
          </span>
          <span className="text-lg font-bold text-(--text-muted)">%</span>
        </div>
        <div className="text-right">
          <span className="text-sm font-semibold text-(--text)">
            {progress.phase_label}
          </span>
          {eta && (
            <p className="mt-1 text-xs text-(--text-muted) font-mono">{eta} remaining</p>
          )}
        </div>
      </div>

      {/* Progress bar */}
      <div className="relative h-2 w-full overflow-hidden rounded-full bg-(--bg-main)">
        <motion.div
          className="absolute inset-y-0 left-0 rounded-full bg-(--accent)"
          initial={{ width: "0%" }}
          animate={{ width: `${progress.percent}%` }}
          transition={{ duration: 0.6, ease: "easeOut" }}
        />
        <motion.div
          className="absolute inset-y-0 left-0 rounded-full bg-white/20"
          style={{ width: `${progress.percent}%` }}
          animate={{ opacity: [0.4, 0, 0.4] }}
          transition={{ duration: 1.2, repeat: Infinity }}
        />
      </div>
    </div>
  );
}

function PhaseTimeline({ currentPhase }: { currentPhase: string }) {
  const phaseIndex = PHASES.indexOf(currentPhase as (typeof PHASES)[number]);

  return (
    <div className="mt-6 flex items-center gap-0.5 sm:gap-1">
      {PHASES.map((phase, i) => {
        const info = PHASE_ICONS[phase];
        const isPast = i < phaseIndex;
        const isActive = phase === currentPhase;

        return (
          <div key={phase} className="flex flex-1 flex-col items-center gap-3">
            {/* Connector line + icon */}
            <div className="flex w-full items-center">
              <div className={`h-px flex-1 transition-colors duration-500 ${
                i === 0 ? "bg-transparent" : isPast ? "bg-(--accent)/40" : "bg-(--border)"
              }`} />
              <div className="relative shrink-0">
                <div
                  className={`flex h-8 w-8 sm:h-10 sm:w-10 items-center justify-center rounded-xl transition-all duration-300 ${
                    isPast
                      ? "bg-(--success)/10 border border-(--success)/30"
                      : isActive
                        ? "bg-(--accent)/10 border border-(--accent)/30"
                        : "bg-(--bg-main) border border-(--border)"
                  }`}
                >
                  {isPast ? (
                    <span className="material-symbols-outlined text-base text-(--success)">check</span>
                  ) : (
                    <span
                      className={`material-symbols-outlined text-base ${
                        isActive ? "text-(--text)" : "text-(--text-muted)/40"
                      }`}
                    >
                      {info.icon}
                    </span>
                  )}
                </div>
                {isActive && (
                  <motion.div
                    className="absolute inset-0 rounded-xl border border-(--accent)/40"
                    animate={{ scale: [1, 1.2, 1], opacity: [0.5, 0, 0.5] }}
                    transition={{ duration: 2, repeat: Infinity }}
                  />
                )}
              </div>
              <div className={`h-px flex-1 transition-colors duration-500 ${
                i === PHASES.length - 1 ? "bg-transparent" : isPast ? "bg-(--accent)/40" : "bg-(--border)"
              }`} />
            </div>
            <span
              className={`text-[10px] sm:text-xs font-medium transition-colors ${
                isPast
                  ? "text-(--success)"
                  : isActive
                    ? "text-(--text)"
                    : "text-(--text-muted)/40"
              }`}
            >
              {info.label}
            </span>
          </div>
        );
      })}
    </div>
  );
}
