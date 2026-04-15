"use client";

import { useEffect, useRef, useState } from "react";
import { usePathname } from "next/navigation";
import Image from "next/image";
import api from "@/lib/api";
import { useTranslation } from "@/i18n";

interface Message {
  role: "user" | "assistant";
  content: string;
  typing?: boolean;
}

export default function ChatBot() {
  const { t, locale } = useTranslation();
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  // Detect finding context from URL: /scans/:id/findings/:findingId
  const findingMatch = pathname.match(
    /\/scans\/[^/]+\/findings\/([0-9a-f-]{36})/
  );
  const findingId = findingMatch?.[1] || null;

  // Auto-scroll to bottom
  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, loading]);

  // Focus input when opened
  useEffect(() => {
    if (open && inputRef.current) {
      inputRef.current.focus();
    }
  }, [open]);

  const typingRef = useRef(false);

  const typeMessage = (fullText: string) => {
    typingRef.current = true;
    // Add empty assistant message with typing flag
    setMessages((prev) => [...prev, { role: "assistant", content: "", typing: true }]);

    const words = fullText.split(" ");
    let current = 0;

    const interval = setInterval(() => {
      if (!typingRef.current) {
        clearInterval(interval);
        return;
      }
      current++;
      const partial = words.slice(0, current).join(" ");
      setMessages((prev) => {
        const updated = [...prev];
        updated[updated.length - 1] = {
          role: "assistant",
          content: partial,
          typing: current < words.length,
        };
        return updated;
      });
      if (current >= words.length) {
        clearInterval(interval);
        typingRef.current = false;
        setLoading(false);
      }
    }, 40);
  };

  const sendMessage = async () => {
    const text = input.trim();
    if (!text || loading) return;

    const userMsg: Message = { role: "user", content: text };
    setMessages((prev) => [...prev, userMsg]);
    setInput("");
    setLoading(true);

    try {
      const res = await api.post("/api/scanner/chat/", {
        message: text,
        history: messages,
        finding_id: findingId,
        lang: locale,
      });
      typeMessage(res.data.reply);
    } catch {
      setLoading(false);
      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: t("chat.error") || "An error occurred. Please try again.",
        },
      ]);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  };

  const clearChat = () => {
    setMessages([]);
  };

  return (
    <>
      {/* Floating bubble */}
      <button
        onClick={() => setOpen(!open)}
        className="fixed bottom-6 right-6 z-50 flex h-14 w-14 items-center justify-center rounded-full bg-(--accent) text-white shadow-lg shadow-black/40 transition-all duration-200 hover:scale-105 hover:bg-(--accent-hover)"
        aria-label={t("chat.toggle") || "Chat"}
      >
        {open ? (
          <span className="material-symbols-outlined text-2xl" aria-hidden>
            close
          </span>
        ) : (
          <span className="material-symbols-outlined text-2xl" aria-hidden>
            chat
          </span>
        )}
      </button>

      {/* Chat panel */}
      {open && (
        <div className="fixed bottom-24 right-6 z-50 flex h-[520px] w-[390px] flex-col overflow-hidden rounded-2xl border border-(--border) bg-(--bg-card) shadow-2xl shadow-black/50">
          {/* Header */}
          <div className="relative px-4 py-3.5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Image
                  src="/logo.png"
                  alt="SecureScan"
                  width={120}
                  height={34}
                  className="h-7 w-auto"
                />
                <span className="text-[11px] font-medium text-white tracking-wide uppercase">
                  AI
                </span>
              </div>
              <div className="flex items-center gap-1">
                {findingId && (
                  <span className="rounded-full bg-(--accent)/15 px-2 py-0.5 text-[10px] font-medium text-white">
                    {t("chat.findingContext") || "Finding context"}
                  </span>
                )}
                <button
                  onClick={clearChat}
                  className="rounded-lg p-1.5 text-(--text-muted) transition-colors hover:bg-white/5 hover:text-(--text)"
                  title={t("chat.clear") || "Clear chat"}
                >
                  <span className="material-symbols-outlined text-base" aria-hidden>
                    delete_sweep
                  </span>
                </button>
              </div>
            </div>

            {/* Beam line */}
            <div className="absolute bottom-0 left-0 right-0 h-px overflow-hidden">
              <div className="beam-line h-full w-full" />
            </div>
          </div>

          {/* Online status bar */}
          <div className="flex items-center gap-2 border-b border-(--border) px-4 py-2 bg-(--bg-main)">
            <span className="relative flex h-2 w-2">
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-(--success) opacity-75" />
              <span className="relative inline-flex h-2 w-2 rounded-full bg-(--success)" />
            </span>
            <span className="text-[11px] text-(--text-muted)">
              {t("chat.online") || "Online"}
            </span>
          </div>

          {/* Messages */}
          <div ref={scrollRef} className="flex-1 overflow-y-auto px-4 py-4 bg-(--bg-main)">
            {messages.length === 0 && (
              <div className="flex h-full flex-col items-center justify-center text-center">
                <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-full bg-(--accent)/10">
                  <span className="material-symbols-outlined text-2xl text-(--accent)" aria-hidden>
                    shield
                  </span>
                </div>
                <p className="text-sm text-(--text-muted) max-w-[260px] leading-relaxed">
                  {findingId
                    ? t("chat.welcomeFinding") ||
                      "Ask me about this vulnerability, review the fix, or ask any security question."
                    : t("chat.welcome") ||
                      "Ask me about OWASP, vulnerabilities, secure coding, or anything security-related."}
                </p>
              </div>
            )}

            {messages.map((msg, i) => (
              <div
                key={i}
                className={`flex ${i > 0 ? "mt-5" : ""} ${msg.role === "user" ? "justify-end" : "justify-start"}`}
              >
                <div
                  className={`max-w-[85%] rounded-2xl px-3.5 py-2.5 text-sm leading-relaxed ${
                    msg.role === "user"
                      ? "bg-(--accent) text-white"
                      : "bg-(--bg-card) border border-(--border) text-(--text)"
                  }`}
                >
                  {msg.role === "assistant" ? (
                    <div className="prose prose-invert prose-sm max-w-none [&_pre]:bg-black/30 [&_pre]:rounded-lg [&_pre]:p-2 [&_code]:text-(--accent-light)">
                      <span
                        dangerouslySetInnerHTML={{
                          __html: formatMarkdown(msg.content),
                        }}
                      />
                      {msg.typing && (
                        <span className="inline-block ml-0.5 w-1.5 h-4 bg-(--accent) animate-pulse align-middle" />
                      )}
                    </div>
                  ) : (
                    msg.content
                  )}
                </div>
              </div>
            ))}

            {loading && !typingRef.current && (
              <div className="mt-5 flex justify-start">
                <div className="flex items-center gap-1.5 rounded-2xl bg-(--bg-card) border border-(--border) px-4 py-3">
                  <span className="h-2 w-2 animate-bounce rounded-full bg-(--accent) [animation-delay:0ms]" />
                  <span className="h-2 w-2 animate-bounce rounded-full bg-(--accent) [animation-delay:150ms]" />
                  <span className="h-2 w-2 animate-bounce rounded-full bg-(--accent) [animation-delay:300ms]" />
                </div>
              </div>
            )}
          </div>

          {/* Input */}
          <div className="border-t border-(--border) bg-(--bg-card) px-3 py-3">
            <div className="flex items-center gap-2">
              <input
                ref={inputRef}
                type="text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={handleKeyDown}
                placeholder={t("chat.placeholder") || "Ask a security question..."}
                className="flex-1 rounded-xl border border-(--border) bg-(--bg-main) px-3.5 py-2.5 text-sm text-(--text) placeholder:text-(--text-muted) outline-none transition-colors focus:border-(--accent)/50 focus:ring-1 focus:ring-(--accent)/25"
                disabled={loading}
              />
              <button
                onClick={sendMessage}
                disabled={!input.trim() || loading}
                className="flex h-10 w-10 items-center justify-center rounded-xl bg-(--accent) text-white transition-colors hover:bg-(--accent-hover) disabled:opacity-40"
              >
                <span className="material-symbols-outlined text-lg" aria-hidden>
                  send
                </span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Beam line animation */}
      <style jsx>{`
        .beam-line {
          background: linear-gradient(
            90deg,
            transparent 0%,
            var(--accent) 30%,
            var(--accent-light, #60a5fa) 50%,
            var(--accent) 70%,
            transparent 100%
          );
          background-size: 200% 100%;
          animation: beam-sweep 2.5s ease-in-out infinite;
        }
        @keyframes beam-sweep {
          0% {
            background-position: 200% 0;
          }
          100% {
            background-position: -200% 0;
          }
        }
      `}</style>
    </>
  );
}

/**
 * Minimal markdown → HTML for chat messages.
 * Handles code blocks, inline code, bold, italic, and line breaks.
 */
function formatMarkdown(text: string): string {
  let html = text
    // Escape HTML
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    // Code blocks: ```lang\n...\n```
    .replace(/```(\w*)\n([\s\S]*?)```/g, (_m, _lang, code) => {
      return `<pre><code>${code.trim()}</code></pre>`;
    })
    // Inline code
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    // Bold
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    // Italic
    .replace(/\*(.+?)\*/g, "<em>$1</em>")
    // Line breaks
    .replace(/\n/g, "<br/>");

  return html;
}
