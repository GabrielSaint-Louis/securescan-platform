"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import api from "@/lib/api";

export interface InAppNotification {
  id: string;
  notif_type: string;
  title: string;
  message: string;
  link: string;
  icon: string;
  is_read: boolean;
  created_at: string;
}

const POLL_INTERVAL_MS = 30_000; // 30 seconds

export function useNotifications() {
  const [notifications, setNotifications] = useState<InAppNotification[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const fetchNotifications = useCallback(async () => {
    try {
      const [listRes, countRes] = await Promise.all([
        api.get<{ results: InAppNotification[] }>("/api/monitoring/notifications/", {
          params: { page_size: 20 },
        }),
        api.get<{ count: number }>("/api/monitoring/notifications/unread-count/"),
      ]);
      setNotifications(listRes.data.results ?? listRes.data);
      setUnreadCount(countRes.data.count);
    } catch {
      // silently fail — user might not be authenticated
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchNotifications();
    intervalRef.current = setInterval(fetchNotifications, POLL_INTERVAL_MS);
    return () => {
      if (intervalRef.current) clearInterval(intervalRef.current);
    };
  }, [fetchNotifications]);

  const markAsRead = useCallback(async (id: string) => {
    setNotifications((prev) =>
      prev.map((n) => (n.id === id ? { ...n, is_read: true } : n))
    );
    setUnreadCount((prev) => Math.max(0, prev - 1));
    try {
      await api.post(`/api/monitoring/notifications/${id}/read/`);
    } catch {
      fetchNotifications();
    }
  }, [fetchNotifications]);

  const markAllAsRead = useCallback(async () => {
    setNotifications((prev) => prev.map((n) => ({ ...n, is_read: true })));
    setUnreadCount(0);
    try {
      await api.post("/api/monitoring/notifications/read-all/");
    } catch {
      fetchNotifications();
    }
  }, [fetchNotifications]);

  return { notifications, unreadCount, loading, markAsRead, markAllAsRead, refresh: fetchNotifications };
}
