"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useNotifications } from "@/hooks/useNotifications";
import { useTranslation } from "@/i18n";

const NOTIF_COLORS: Record<string, string> = {
  scan_completed: "text-green-400",
  scan_failed: "text-red-400",
  new_critical: "text-red-500",
  new_high: "text-orange-400",
  score_decreased: "text-yellow-400",
  fix_applied: "text-blue-400",
  bounty_level_up: "text-amber-400",
};

function timeAgo(dateStr: string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  const minutes = Math.floor(diff / 60000);
  if (minutes < 1) return "à l'instant";
  if (minutes < 60) return `${minutes}min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h`;
  const days = Math.floor(hours / 24);
  return `${days}j`;
}

export default function NotificationDropdown() {
  const { t } = useTranslation();
  const { notifications, unreadCount, markAsRead, markAllAsRead } =
    useNotifications();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  // Close on outside click
  useEffect(() => {
    function handleClick(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    if (open) document.addEventListener("mousedown", handleClick);
    return () => document.removeEventListener("mousedown", handleClick);
  }, [open]);

  // Close on Escape
  useEffect(() => {
    function handleKey(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }
    if (open) document.addEventListener("keydown", handleKey);
    return () => document.removeEventListener("keydown", handleKey);
  }, [open]);

  return (
    <div ref={ref} className="relative">
      {/* Bell button */}
      <button
        type="button"
        onClick={() => {
          if (!open) {
            notifications.forEach((n) => {
              if (!n.is_read) markAsRead(n.id);
            });
          }
          setOpen((prev) => !prev);
        }}
        className="relative rounded p-1.5 text-(--text-muted) hover:bg-(--bg-card) hover:text-(--text)"
        aria-label={t("app.header.notifications")}
      >
        <span className="material-symbols-outlined text-xl">notifications</span>
        {unreadCount > 0 && (
          <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-(--critical) px-1 text-[10px] font-bold text-white">
            {unreadCount > 99 ? "99+" : unreadCount}
          </span>
        )}
      </button>

      {/* Dropdown panel */}
      {open && (
        <div className="absolute right-0 top-full mt-2 w-80 max-h-[28rem] overflow-hidden rounded-lg border border-(--border) bg-(--bg-card) shadow-xl z-50 flex flex-col">
          {/* Header */}
          <div className="flex items-center justify-between border-b border-(--border) px-4 py-3">
            <h3 className="text-sm font-semibold text-(--text)">
              Notifications
            </h3>
            {unreadCount > 0 && (
              <button
                onClick={() => markAllAsRead()}
                className="text-xs text-(--accent) hover:underline"
              >
                Tout marquer comme lu
              </button>
            )}
          </div>

          {/* Notification list */}
          <div className="overflow-y-auto flex-1">
            {notifications.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-10 text-(--text-muted)">
                <span className="material-symbols-outlined text-3xl mb-2">
                  notifications_off
                </span>
                <p className="text-sm">Aucune notification</p>
              </div>
            ) : (
              notifications.map((notif) => {
                const content = (
                  <div
                    key={notif.id}
                    onClick={() => {
                      if (!notif.is_read) markAsRead(notif.id);
                      if (notif.link) setOpen(false);
                    }}
                    className={`flex gap-3 px-4 py-3 border-b border-(--border) last:border-0 cursor-pointer transition hover:bg-white/5 ${
                      !notif.is_read ? "bg-white/[0.03]" : ""
                    }`}
                  >
                    {/* Icon */}
                    <div className="flex-shrink-0 pt-0.5">
                      <span
                        className={`material-symbols-outlined text-lg ${
                          NOTIF_COLORS[notif.notif_type] || "text-(--text-muted)"
                        }`}
                      >
                        {notif.icon}
                      </span>
                    </div>

                    {/* Content */}
                    <div className="flex-1 min-w-0">
                      <p
                        className={`text-sm leading-snug ${
                          !notif.is_read
                            ? "text-(--text) font-medium"
                            : "text-(--text-muted)"
                        }`}
                      >
                        {notif.title}
                      </p>
                      {notif.message && (
                        <p className="text-xs text-(--text-muted) mt-0.5 truncate">
                          {notif.message}
                        </p>
                      )}
                      <p className="text-[11px] text-(--text-muted) mt-1">
                        {timeAgo(notif.created_at)}
                      </p>
                    </div>

                    {/* Unread dot */}
                    {!notif.is_read && (
                      <div className="flex-shrink-0 pt-1.5">
                        <span className="block h-2 w-2 rounded-full bg-(--accent)" />
                      </div>
                    )}
                  </div>
                );

                return notif.link ? (
                  <Link key={notif.id} href={notif.link} className="block">
                    {content}
                  </Link>
                ) : (
                  <div key={notif.id}>{content}</div>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}
