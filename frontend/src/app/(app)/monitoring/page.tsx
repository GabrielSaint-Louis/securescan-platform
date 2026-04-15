"use client";

import { useEffect, useState, useCallback, useRef } from "react";
import toast, { Toaster } from "react-hot-toast";
import { useTranslation } from "@/i18n";
import api from "@/lib/api";

interface MonitoredRepo {
  id: string;
  repo_full_name: string;
  github_installation_id: number;
  default_branch: string;
  is_active: boolean;
  last_security_score: number | null;
  last_scan_status: string | null;
  last_scan_date: string | null;
  scan_cooldown_minutes: number;
}

interface NotificationChannel {
  id: string;
  channel_type: "slack" | "discord" | "email";
  name: string;
  config: Record<string, string>;
  events: string[];
  is_active: boolean;
}

interface ScanComparison {
  id: string;
  previous_scan_id: string | null;
  current_scan_id: string;
  score_delta: number;
  new_findings_count: number;
  fixed_findings_count: number;
  new_critical_count: number;
  new_high_count: number;
  created_at: string;
}

interface GithubRepo {
  full_name: string;
  clone_url: string;
  private: boolean;
  language: string | null;
}

interface GithubInstallation {
  id: string;
  installation_id: number;
  account_login: string;
}

const CHANNEL_ICONS: Record<string, string> = {
  slack: "tag",
  discord: "forum",
  email: "mail",
};

const EVENT_OPTIONS = [
  { value: "scan.completed", label: "Scan Completed" },
  { value: "scan.failed", label: "Scan Failed" },
  { value: "score.decreased", label: "Score Decreased" },
  { value: "finding.new_critical", label: "New Critical" },
  { value: "finding.new_high", label: "New High" },
];

export default function MonitoringPage() {
  const { t } = useTranslation();
  const [repos, setRepos] = useState<MonitoredRepo[]>([]);
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [history, setHistory] = useState<ScanComparison[]>([]);
  const [selectedRepoId, setSelectedRepoId] = useState<string | null>(null);
  const [tab, setTab] = useState<"repos" | "channels">("repos");
  const [loading, setLoading] = useState(true);

  // Add repo
  const [showAddRepo, setShowAddRepo] = useState(false);
  const [githubRepos, setGithubRepos] = useState<GithubRepo[]>([]);
  const [githubInstallations, setGithubInstallations] = useState<GithubInstallation[]>([]);
  const [githubConnected, setGithubConnected] = useState<boolean | null>(null);
  const [loadingGithub, setLoadingGithub] = useState(false);
  const [selectedGithubRepo, setSelectedGithubRepo] = useState("");
  const [selectedBranch, setSelectedBranch] = useState("main");
  const [repoSearch, setRepoSearch] = useState("");
  const [showDropdown, setShowDropdown] = useState(false);
  const dropdownRef = useRef<HTMLDivElement>(null);

  // Add channel form
  const [showAddChannel, setShowAddChannel] = useState(false);
  const [newChannel, setNewChannel] = useState({
    channel_type: "email" as "slack" | "discord" | "email",
    name: "",
    config: {} as Record<string, string>,
    events: ["scan.completed"] as string[],
  });

  const fetchRepos = useCallback(async () => {
    try {
      const { data } = await api.get("/api/monitoring/repos/");
      setRepos(data);
    } catch {
      toast.error(t("app.monitoring.errorLoadRepos"));
    }
  }, [t]);

  const fetchChannels = useCallback(async () => {
    try {
      const { data } = await api.get("/api/monitoring/channels/");
      setChannels(data);
    } catch {
      toast.error(t("app.monitoring.errorLoadChannels"));
    }
  }, [t]);

  const fetchHistory = useCallback(async (repoId: string) => {
    try {
      const { data } = await api.get(`/api/monitoring/repos/${repoId}/history/`);
      setHistory(data);
    } catch {
      setHistory([]);
    }
  }, []);

  useEffect(() => {
    Promise.all([fetchRepos(), fetchChannels()]).finally(() => setLoading(false));
  }, [fetchRepos, fetchChannels]);

  // Close dropdown on click outside
  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) {
        setShowDropdown(false);
      }
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, []);

  useEffect(() => {
    if (selectedRepoId) fetchHistory(selectedRepoId);
  }, [selectedRepoId, fetchHistory]);

  const handleAddRepoClick = async () => {
    setShowAddRepo(true);
    setLoadingGithub(true);

    try {
      // Check if GitHub is connected
      const { data: me } = await api.get("/api/accounts/me/");
      if (!me.github_connected) {
        setGithubConnected(false);
        setLoadingGithub(false);
        return;
      }
      setGithubConnected(true);

      // Fetch repos and installations in parallel
      const [reposRes, installRes] = await Promise.all([
        api.get("/api/accounts/github/repos/"),
        api.get("/api/accounts/github-app/"),
      ]);
      setGithubRepos(reposRes.data);
      setGithubInstallations(installRes.data);
    } catch {
      setGithubConnected(false);
    } finally {
      setLoadingGithub(false);
    }
  };

  const redirectToGithubOAuth = () => {
    const clientId = process.env.NEXT_PUBLIC_GITHUB_CLIENT_ID || "";
    const redirect = `${window.location.origin}/login`;
    window.location.href = `https://github.com/login/oauth/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirect)}&scope=repo+user:email&state=github_link`;
  };

  const addRepo = async () => {
    if (!selectedGithubRepo) return;

    // Find installation_id from installations
    const installationId = githubInstallations.length > 0
      ? githubInstallations[0].installation_id
      : 0;

    try {
      await api.post("/api/monitoring/repos/", {
        repo_full_name: selectedGithubRepo,
        github_installation_id: installationId,
        default_branch: selectedBranch,
      });
      toast.success(t("app.monitoring.repoAdded"));
      setShowAddRepo(false);
      setSelectedGithubRepo("");
      setSelectedBranch("main");
      setRepoSearch("");
      fetchRepos();
    } catch {
      toast.error(t("app.monitoring.errorAddRepo"));
    }
  };

  const toggleRepo = async (repo: MonitoredRepo) => {
    try {
      await api.patch(`/api/monitoring/repos/${repo.id}/`, { is_active: !repo.is_active });
      fetchRepos();
    } catch {
      toast.error("Error");
    }
  };

  const deleteRepo = async (id: string) => {
    try {
      await api.delete(`/api/monitoring/repos/${id}/`);
      toast.success(t("app.monitoring.repoRemoved"));
      fetchRepos();
    } catch {
      toast.error("Error");
    }
  };

  const addChannel = async () => {
    try {
      await api.post("/api/monitoring/channels/", newChannel);
      toast.success(t("app.monitoring.channelAdded"));
      setShowAddChannel(false);
      setNewChannel({ channel_type: "slack", name: "", config: {}, events: ["scan.completed"] });
      fetchChannels();
    } catch {
      toast.error(t("app.monitoring.errorAddChannel"));
    }
  };

  const testChannel = async (id: string) => {
    try {
      await api.post(`/api/monitoring/channels/${id}/test/`);
      toast.success(t("app.monitoring.testSent"));
    } catch {
      toast.error(t("app.monitoring.testFailed"));
    }
  };

  const deleteChannel = async (id: string) => {
    try {
      await api.delete(`/api/monitoring/channels/${id}/`);
      toast.success(t("app.monitoring.channelRemoved"));
      fetchChannels();
    } catch {
      toast.error("Error");
    }
  };

  const toggleEvent = (event: string) => {
    setNewChannel((prev) => ({
      ...prev,
      events: prev.events.includes(event)
        ? prev.events.filter((e) => e !== event)
        : [...prev.events, event],
    }));
  };

  const filteredGithubRepos = githubRepos.filter((r) =>
    r.full_name.toLowerCase().includes(repoSearch.toLowerCase())
  );

  if (loading) {
    return (
      <div className="flex h-full items-center justify-center">
        <span className="material-symbols-outlined animate-spin text-3xl text-(--text-muted)">progress_activity</span>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-5xl px-3 py-4 sm:p-6">
      <Toaster position="top-right" />

      {/* Header */}
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-bold text-(--text)">{t("app.monitoring.title")}</h1>
        {tab === "repos" ? (
          <button
            type="button"
            onClick={handleAddRepoClick}
            className="flex items-center gap-2 rounded-lg bg-(--accent) px-4 py-2 text-sm font-medium text-white hover:opacity-90"
          >
            <span className="material-symbols-outlined text-base">add</span>
            {t("app.monitoring.addRepo")}
          </button>
        ) : (
          <button
            type="button"
            onClick={() => setShowAddChannel(true)}
            className="flex items-center gap-2 rounded-lg bg-(--accent) px-4 py-2 text-sm font-medium text-white hover:opacity-90"
          >
            <span className="material-symbols-outlined text-base">add</span>
            {t("app.monitoring.addChannel")}
          </button>
        )}
      </div>

      {/* Tabs */}
      <div className="mb-8 flex gap-1 rounded-lg bg-(--bg-card) p-1 border border-(--border)">
        <button
          type="button"
          onClick={() => setTab("repos")}
          className={`flex-1 rounded-md px-4 py-2 text-sm font-medium transition-colors ${
            tab === "repos" ? "bg-(--accent) text-white" : "text-(--text-muted) hover:text-(--text)"
          }`}
        >
          <span className="material-symbols-outlined mr-1 text-base align-middle">monitoring</span>
          {t("app.monitoring.tabRepos")}
        </button>
        <button
          type="button"
          onClick={() => setTab("channels")}
          className={`flex-1 rounded-md px-4 py-2 text-sm font-medium transition-colors ${
            tab === "channels" ? "bg-(--accent) text-white" : "text-(--text-muted) hover:text-(--text)"
          }`}
        >
          <span className="material-symbols-outlined mr-1 text-base align-middle">notifications</span>
          {t("app.monitoring.tabChannels")}
        </button>
      </div>

      {/* Repos Tab */}
      {tab === "repos" && (
        <div>
          {/* Add repo panel */}
          {showAddRepo && (
            <div className="mt-6 mb-8 rounded-xl border border-(--border) bg-(--bg-card) p-6">
              <h3 className="text-lg font-semibold text-(--text)">{t("app.monitoring.addRepo")}</h3>

              {loadingGithub ? (
                <div className="mt-6 flex items-center justify-center py-8">
                  <span className="h-4 w-4 animate-spin rounded-full border-2 border-white/30 border-t-white" />
                  <span className="ml-2 text-sm text-(--text-muted)">{t("app.monitoring.searchRepos")}</span>
                </div>
              ) : githubConnected === false ? (
                /* GitHub not connected — redirect to OAuth */
                <div className="mt-6 flex flex-col items-center gap-4 py-6">
                  <span className="material-symbols-outlined text-4xl text-(--text-muted)">link_off</span>
                  <p className="text-sm text-(--text-muted) text-center">{t("app.monitoring.githubNotConnected")}</p>
                  <button
                    type="button"
                    onClick={redirectToGithubOAuth}
                    className="flex items-center gap-2 rounded-lg bg-[#24292f] px-5 py-2.5 text-sm font-medium text-white hover:bg-[#32383f]"
                  >
                    <svg className="h-5 w-5" fill="currentColor" viewBox="0 0 24 24"><path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z"/></svg>
                    {t("app.monitoring.connectGithub")}
                  </button>
                  <button type="button" onClick={() => setShowAddRepo(false)} className="text-sm text-(--text-muted) hover:text-(--text)">
                    {t("app.monitoring.cancel")}
                  </button>
                </div>
              ) : (
                /* GitHub connected — dropdown repo picker (same as SubmitForm) */
                <div className="mt-5 space-y-4">
                  <div ref={dropdownRef} className="relative">
                    <label className="mb-1.5 block text-sm font-medium text-(--text)">
                      {t("app.submitForm.importGithub")}
                    </label>
                    <button
                      type="button"
                      onClick={() => setShowDropdown(!showDropdown)}
                      className="flex w-full items-center justify-between rounded-lg border border-(--border) bg-(--bg-main) px-4 py-2.5 text-sm text-(--text) hover:border-(--accent)/50 transition cursor-pointer"
                    >
                      <span className="flex items-center gap-2">
                        <svg className="h-4 w-4" viewBox="0 0 24 24" fill="currentColor">
                          <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0 0 24 12c0-6.63-5.37-12-12-12z" />
                        </svg>
                        {selectedGithubRepo
                          ? selectedGithubRepo
                          : t("app.submitForm.selectRepo")}
                      </span>
                      <span className="material-symbols-outlined text-lg text-(--text-muted)">
                        {showDropdown ? "expand_less" : "expand_more"}
                      </span>
                    </button>

                    {showDropdown && (
                      <div className="absolute z-50 mt-1 w-full rounded-lg border border-(--border) bg-(--bg-card) shadow-xl">
                        <div className="p-2">
                          <input
                            type="text"
                            value={repoSearch}
                            onChange={(e) => setRepoSearch(e.target.value)}
                            placeholder={t("app.monitoring.searchRepos")}
                            className="w-full rounded-md border border-(--border) bg-(--bg-main) px-3 py-2 text-sm text-(--text) placeholder:text-(--text-muted) outline-none focus:border-(--accent)/50"
                            autoFocus
                          />
                        </div>
                        <ul className="max-h-64 overflow-y-auto py-1">
                          {filteredGithubRepos.length === 0 ? (
                            <li className="px-4 py-3 text-sm text-(--text-muted) text-center">
                              {t("app.monitoring.noGithubRepos")}
                            </li>
                          ) : (
                            filteredGithubRepos.map((gr) => (
                              <li key={gr.full_name}>
                                <button
                                  type="button"
                                  onClick={() => { setSelectedGithubRepo(gr.full_name); setShowDropdown(false); setRepoSearch(""); }}
                                  className="flex w-full items-center gap-3 px-4 py-2.5 text-left text-sm hover:bg-white/5 transition cursor-pointer"
                                >
                                  <span className="material-symbols-outlined text-base text-(--text-muted)">
                                    {gr.private ? "lock" : "public"}
                                  </span>
                                  <div className="min-w-0 flex-1">
                                    <p className="truncate font-medium text-(--text)">{gr.full_name}</p>
                                  </div>
                                  {gr.language && (
                                    <span className="text-xs text-(--text-muted)">{gr.language}</span>
                                  )}
                                </button>
                              </li>
                            ))
                          )}
                        </ul>
                      </div>
                    )}
                  </div>

                  {selectedGithubRepo && (
                    <div className="mt-2">
                      <label className="mb-1.5 block text-sm font-medium text-(--text)">{t("app.monitoring.branch")}</label>
                      <input
                        type="text"
                        value={selectedBranch}
                        onChange={(e) => setSelectedBranch(e.target.value)}
                        className="w-full rounded-lg border border-(--border) bg-(--bg-main) px-4 py-2.5 text-sm text-(--text) outline-none focus:border-(--accent)/50"
                      />
                    </div>
                  )}

                  <div className="flex gap-3 pt-2">
                    <button
                      type="button"
                      onClick={addRepo}
                      disabled={!selectedGithubRepo}
                      className="inline-flex items-center gap-2 rounded-lg bg-(--accent) px-5 py-2.5 text-sm font-medium text-white shadow-sm hover:bg-(--accent-hover) disabled:opacity-50 disabled:cursor-not-allowed"
                    >
                      <span className="material-symbols-outlined text-base">add</span>
                      {t("app.monitoring.save")}
                    </button>
                    <button type="button" onClick={() => { setShowAddRepo(false); setRepoSearch(""); setSelectedGithubRepo(""); setShowDropdown(false); }} className="rounded-lg border border-(--border) px-4 py-2.5 text-sm text-(--text-muted) hover:text-(--text)">
                      {t("app.monitoring.cancel")}
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Repos table */}
          {repos.length === 0 ? (
            <div className="mt-6 rounded-xl border border-(--border) bg-(--bg-card) p-16 text-center space-y-4">
              <span className="material-symbols-outlined text-5xl text-(--text-muted)">monitoring</span>
              <p className="text-(--text-muted)">{t("app.monitoring.noRepos")}</p>
            </div>
          ) : (
            <div className="mt-6 overflow-hidden rounded-xl border border-(--border)">
              <table className="w-full">
                <thead className="bg-(--bg-card)">
                  <tr>
                    <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.monitoring.repository")}</th>
                    <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.monitoring.branch")}</th>
                    <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.monitoring.score")}</th>
                    <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.monitoring.lastScan")}</th>
                    <th className="px-4 py-3 text-left text-xs font-medium uppercase text-(--text-muted)">{t("app.monitoring.status")}</th>
                    <th className="px-4 py-3 text-right text-xs font-medium uppercase text-(--text-muted)">{t("app.monitoring.actions")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-(--border)">
                  {repos.map((repo) => (
                    <tr key={repo.id} className="bg-(--bg) hover:bg-(--bg-card) transition-colors">
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          onClick={() => setSelectedRepoId(selectedRepoId === repo.id ? null : repo.id)}
                          className="font-medium text-(--text) hover:text-(--accent)"
                        >
                          {repo.repo_full_name}
                        </button>
                      </td>
                      <td className="px-4 py-3 text-sm text-(--text-muted)">{repo.default_branch}</td>
                      <td className="px-4 py-3">
                        {repo.last_security_score != null ? (
                          <span className={`text-sm font-semibold ${repo.last_security_score >= 70 ? "text-green-400" : repo.last_security_score >= 40 ? "text-yellow-400" : "text-red-400"}`}>
                            {repo.last_security_score.toFixed(0)}/100
                          </span>
                        ) : (
                          <span className="text-sm text-(--text-muted)">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-sm text-(--text-muted)">
                        {repo.last_scan_date ? new Date(repo.last_scan_date).toLocaleDateString() : "—"}
                      </td>
                      <td className="px-4 py-3">
                        <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${
                          repo.is_active ? "bg-green-500/10 text-green-400" : "bg-red-500/10 text-red-400"
                        }`}>
                          {repo.is_active ? t("app.monitoring.active") : t("app.monitoring.paused")}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="flex items-center justify-end gap-1">
                          <button type="button" onClick={() => toggleRepo(repo)} className="rounded p-1 text-(--text-muted) hover:text-(--text)" title={repo.is_active ? "Pause" : "Resume"}>
                            <span className="material-symbols-outlined text-lg">{repo.is_active ? "pause" : "play_arrow"}</span>
                          </button>
                          <button type="button" onClick={() => deleteRepo(repo.id)} className="rounded p-1 text-(--text-muted) hover:text-red-400" title="Delete">
                            <span className="material-symbols-outlined text-lg">delete</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* History panel */}
          {selectedRepoId && history.length > 0 && (
            <div className="mt-8 rounded-xl border border-(--border) bg-(--bg-card) p-6 space-y-4">
              <h3 className="text-lg font-semibold text-(--text)">{t("app.monitoring.scanHistory")}</h3>
              <div className="space-y-2">
                {history.map((cmp) => (
                  <div key={cmp.id} className="flex items-center justify-between rounded-lg border border-(--border) bg-(--bg) px-4 py-3">
                    <div className="flex items-center gap-4">
                      <span className={`material-symbols-outlined ${cmp.score_delta >= 0 ? "text-green-400" : "text-red-400"}`}>
                        {cmp.score_delta >= 0 ? "trending_up" : "trending_down"}
                      </span>
                      <div>
                        <p className="text-sm font-medium text-(--text)">
                          {cmp.score_delta >= 0 ? "+" : ""}{cmp.score_delta.toFixed(1)} pts
                        </p>
                        <p className="text-xs text-(--text-muted)">
                          {new Date(cmp.created_at).toLocaleString()}
                        </p>
                      </div>
                    </div>
                    <div className="flex gap-4 text-xs">
                      <span className="text-red-400">+{cmp.new_critical_count} crit</span>
                      <span className="text-orange-400">+{cmp.new_high_count} high</span>
                      <span className="text-green-400">{cmp.fixed_findings_count} fixed</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Channels Tab */}
      {tab === "channels" && (
        <div>
          {/* Add channel form — email only */}
          {showAddChannel && (
            <div className="mt-6 mb-8 rounded-xl border border-(--border) bg-(--bg-card) p-6">
              <h3 className="text-lg font-semibold text-(--text)">{t("app.monitoring.addChannel")}</h3>

              <div className="mt-5">
                <label className="mb-1.5 block text-sm font-medium text-(--text)">{t("app.monitoring.channelName")}</label>
                <input
                  type="text"
                  placeholder={t("app.monitoring.channelNamePlaceholder")}
                  value={newChannel.name}
                  onChange={(e) => setNewChannel({ ...newChannel, name: e.target.value })}
                  className="w-full rounded-lg border border-(--border) bg-(--bg-main) px-4 py-2.5 text-sm text-(--text) outline-none focus:border-(--accent)/50"
                />
              </div>

              <div className="mt-4">
                <label className="mb-1.5 block text-sm font-medium text-(--text)">Email</label>
                <input
                  type="email"
                  placeholder="alerts@example.com"
                  value={newChannel.config.email || ""}
                  onChange={(e) => setNewChannel({ ...newChannel, channel_type: "email", config: { email: e.target.value } })}
                  className="w-full rounded-lg border border-(--border) bg-(--bg-main) px-4 py-2.5 text-sm text-(--text) outline-none focus:border-(--accent)/50"
                />
              </div>

              {/* Event subscriptions */}
              <div className="mt-5">
                <label className="mb-2 block text-sm font-medium text-(--text)">{t("app.monitoring.events")}</label>
                <div className="flex flex-wrap gap-2">
                  {EVENT_OPTIONS.map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      onClick={() => toggleEvent(opt.value)}
                      className={`rounded-full border px-3 py-1.5 text-xs transition-colors ${
                        newChannel.events.includes(opt.value)
                          ? "border-(--accent) bg-(--accent)/10 text-(--accent)"
                          : "border-(--border) text-(--text-muted) hover:text-(--text)"
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="mt-6 flex gap-3">
                <button type="button" onClick={addChannel} className="inline-flex items-center gap-2 rounded-lg bg-(--accent) px-5 py-2.5 text-sm font-medium text-white shadow-sm hover:bg-(--accent-hover)">
                  <span className="material-symbols-outlined text-base">add</span>
                  {t("app.monitoring.save")}
                </button>
                <button type="button" onClick={() => setShowAddChannel(false)} className="rounded-lg border border-(--border) px-4 py-2.5 text-sm text-(--text-muted) hover:text-(--text)">
                  {t("app.monitoring.cancel")}
                </button>
              </div>
            </div>
          )}

          {/* Channel cards */}
          {channels.length === 0 ? (
            <div className="mt-6 rounded-xl border border-(--border) bg-(--bg-card) p-16 text-center">
              <span className="material-symbols-outlined text-5xl text-(--text-muted)">notifications_off</span>
              <p className="mt-4 text-(--text-muted)">{t("app.monitoring.noChannels")}</p>
            </div>
          ) : (
            <div className="mt-6 grid gap-4 md:grid-cols-2">
              {channels.map((ch) => (
                <div key={ch.id} className="rounded-xl border border-(--border) bg-(--bg-card) p-5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="material-symbols-outlined text-xl text-(--accent)">mail</span>
                      <span className="font-medium text-(--text)">{ch.name}</span>
                    </div>
                    <span className={`h-2 w-2 rounded-full ${ch.is_active ? "bg-green-400" : "bg-red-400"}`} />
                  </div>

                  <p className="mt-2 text-sm text-(--text-muted)">{ch.config.email}</p>

                  <div className="mt-3 flex flex-wrap gap-1">
                    {ch.events.map((ev) => (
                      <span key={ev} className="rounded-full border border-(--border) px-2 py-0.5 text-xs text-(--text-muted)">
                        {ev}
                      </span>
                    ))}
                  </div>

                  <div className="mt-4 flex gap-2">
                    <button type="button" onClick={() => testChannel(ch.id)} className="flex items-center gap-1 rounded-lg border border-(--border) px-3 py-1.5 text-xs text-(--text-muted) hover:text-(--text)">
                      <span className="material-symbols-outlined text-sm">send</span>
                      {t("app.monitoring.test")}
                    </button>
                    <button type="button" onClick={() => deleteChannel(ch.id)} className="flex items-center gap-1 rounded-lg border border-(--border) px-3 py-1.5 text-xs text-red-400 hover:bg-red-500/10">
                      <span className="material-symbols-outlined text-sm">delete</span>
                      {t("app.monitoring.delete")}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
