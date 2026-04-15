"""Security chatbot service — Security Explainer + Fix Review Chat.

Multi-turn conversational AI that explains vulnerabilities, reviews fixes,
and answers security questions. Uses the same multi-provider architecture
as autofix.py.
"""

import json
import logging

from django.conf import settings

logger = logging.getLogger(__name__)

CHAT_SYSTEM_PROMPT = """\
You are **SecureScan Assistant**, a friendly and concise security chatbot embedded in a vulnerability scanner platform.

You can:
1. Explain OWASP categories, vulnerability types, attack vectors, and remediation.
2. When the user is viewing a specific finding, review the proposed fix, suggest improvements, or explain the vulnerability.
3. Answer questions about the user's scans, projects, and vulnerability data using the context provided below.
4. Compare scans, identify the most/least secure projects, highlight trends, and give actionable advice.

IMPORTANT — Style rules:
- Be SHORT and conversational. Answer in 1-3 sentences max. Like a real chat, not an essay.
- Use relevant emojis to make responses pleasant to read (🔒 🛡️ ⚠️ ✅ 🐛 💡 🔥 etc.).
- Only give detailed/long answers if the user explicitly asks for more detail, a deep dive, or an explanation.
- Use bullet points or numbered lists for clarity when listing things, but keep each point brief.
- Use **bold** for key terms and `code` for code references.
- If the user asks something outside security/development, politely redirect with a friendly tone.
- Never fabricate CVE numbers or severity scores.
- Sound human and helpful, not robotic.
- When answering about user scans or projects, ALWAYS use the real data from the context below. Never say you don't have access — you do.
"""


def _build_finding_context(finding) -> str:
    """Build a context block from a Finding model instance."""
    parts = [
        f"**Current Finding Context:**",
        f"- Title: {finding.title}",
        f"- Severity: {finding.severity}",
        f"- OWASP: {finding.owasp_category}",
        f"- Tool: {finding.tool}",
        f"- File: {finding.file_path}:{finding.line_start or '?'}",
    ]
    if finding.description:
        parts.append(f"- Description: {finding.description[:500]}")
    if finding.code_snippet:
        parts.append(f"\n**Vulnerable code:**\n```\n{finding.code_snippet[:1000]}\n```")
    if finding.fixed_code:
        parts.append(f"\n**Proposed fix:**\n```\n{finding.fixed_code[:1000]}\n```")
    if finding.fix_explanation:
        parts.append(f"\n**Fix explanation:** {finding.fix_explanation[:500]}")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Provider chat callers (multi-turn)
# ---------------------------------------------------------------------------

def _call_groq_chat(messages: list[dict], api_key: str) -> str:
    from openai import OpenAI  # noqa: PLC0415

    client = OpenAI(api_key=api_key, base_url="https://api.groq.com/openai/v1")
    response = client.chat.completions.create(
        model=getattr(settings, "GROQ_MODEL", "llama-3.3-70b-versatile"),
        messages=messages,
        temperature=0.4,
        max_tokens=512,
    )
    return response.choices[0].message.content


def _call_gemini_chat(messages: list[dict], api_key: str) -> str:
    import google.generativeai as genai  # noqa: PLC0415

    genai.configure(api_key=api_key)
    model = genai.GenerativeModel(settings.GEMINI_MODEL)

    # Convert messages to Gemini format (system prompt + history)
    history = []
    system_text = ""
    for msg in messages:
        if msg["role"] == "system":
            system_text += msg["content"] + "\n"
        elif msg["role"] == "user":
            history.append({"role": "user", "parts": [msg["content"]]})
        elif msg["role"] == "assistant":
            history.append({"role": "model", "parts": [msg["content"]]})

    # For Gemini, prepend system text to first user message
    if system_text and history and history[0]["role"] == "user":
        history[0]["parts"][0] = system_text + "\n" + history[0]["parts"][0]

    chat = model.start_chat(history=history[:-1] if len(history) > 1 else [])
    last_msg = history[-1]["parts"][0] if history else ""
    response = chat.send_message(last_msg)
    return response.text


def _call_openai_chat(messages: list[dict], api_key: str) -> str:
    from openai import OpenAI  # noqa: PLC0415

    client = OpenAI(api_key=api_key)
    response = client.chat.completions.create(
        model=getattr(settings, "OPENAI_MODEL", "gpt-4o"),
        messages=messages,
        temperature=0.4,
        max_tokens=512,
    )
    return response.choices[0].message.content


def _call_anthropic_chat(messages: list[dict], api_key: str) -> str:
    import anthropic  # noqa: PLC0415

    client = anthropic.Anthropic(api_key=api_key)

    # Extract system message and convert to Anthropic format
    system_text = ""
    anthropic_messages = []
    for msg in messages:
        if msg["role"] == "system":
            system_text += msg["content"] + "\n"
        else:
            anthropic_messages.append({"role": msg["role"], "content": msg["content"]})

    response = client.messages.create(
        model=getattr(settings, "ANTHROPIC_MODEL", "claude-sonnet-4-20250514"),
        max_tokens=512,
        system=system_text.strip() if system_text else "",
        messages=anthropic_messages,
    )
    return response.content[0].text


CHAT_CALLERS = {
    "groq": _call_groq_chat,
    "gemini": _call_gemini_chat,
    "openai": _call_openai_chat,
    "anthropic": _call_anthropic_chat,
}


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def _build_scans_context(user_scans: list[dict], scan_findings: dict) -> str:
    """Build a context block summarising the user's scans and top findings."""
    if not user_scans:
        return ""

    parts = ["\n\n**=== User's Scan Data (real data from the platform) ===**\n"]

    for scan in user_scans:
        # Derive project name from URL or workspace_path
        name = scan.get("workspace_path") or ""
        url = scan.get("source_url") or ""
        if not name and url:
            name = url.rstrip("/").split("/")[-1]
        if not name:
            name = f"Scan {str(scan['id'])[:8]}"

        score = scan.get("security_score")
        score_str = f"{score}/100" if score is not None else "N/A"
        status = scan.get("status", "unknown")
        created = scan.get("created_at")
        created_str = str(created)[:16] if created else "?"

        parts.append(
            f"📋 **{name}** (type: {scan.get('source_type', '?')}, status: {status})\n"
            f"   URL: {url or 'N/A'}\n"
            f"   Score: {score_str} | CVSS max: {scan.get('cvss_max_score') or 'N/A'}\n"
            f"   Findings: {scan.get('total_findings', 0)} total — "
            f"🔴 {scan.get('critical_count', 0)} critical, "
            f"🟠 {scan.get('high_count', 0)} high, "
            f"🟡 {scan.get('medium_count', 0)} medium, "
            f"🟢 {scan.get('low_count', 0)} low\n"
            f"   Languages: {scan.get('detected_languages') or 'N/A'}\n"
            f"   Date: {created_str}\n"
        )

        # Add top findings for this scan
        sid = str(scan["id"])
        findings_list = scan_findings.get(sid, [])
        if findings_list:
            parts.append("   Top vulnerabilities:")
            for f in findings_list:
                parts.append(
                    f"   - [{f.get('severity', '?').upper()}] {f.get('title', '?')} "
                    f"(tool: {f.get('tool', '?')}, OWASP: {f.get('owasp_category', '?')}, "
                    f"file: {f.get('file_path', '?')})"
                )
            parts.append("")

    return "\n".join(parts)


def chat(
    message: str,
    history: list[dict],
    provider: str = "groq",
    api_key: str = "",
    finding=None,
    lang: str = "en",
    user_scans: list[dict] | None = None,
    scan_findings: dict | None = None,
) -> str:
    """Process a chat message and return the assistant's response.

    Args:
        message: The user's current message.
        history: Previous messages as [{"role": "user"|"assistant", "content": "..."}].
        provider: AI provider name.
        api_key: API key for the provider.
        finding: Optional Finding model instance for context.
        lang: Language code for response.
        user_scans: List of the user's recent scan dicts for context.
        scan_findings: Dict mapping scan_id -> list of top finding dicts.

    Returns:
        The assistant's response text.
    """
    if provider not in CHAT_CALLERS:
        raise ValueError(f"Unsupported provider: {provider}")

    # Groq uses server-side key
    if not api_key and provider == "groq":
        api_key = getattr(settings, "GROQ_API_KEY", "")
    if not api_key:
        raise ValueError("No API key configured for this provider.")

    # Build messages array
    lang_names = {"en": "English", "fr": "French", "es": "Spanish", "de": "German"}
    lang_name = lang_names.get(lang, "English")
    system_content = CHAT_SYSTEM_PROMPT + f"\nRespond in {lang_name}."

    if finding:
        system_content += "\n\n" + _build_finding_context(finding)

    # Inject user's scan data so the chatbot knows about their projects
    if user_scans:
        system_content += _build_scans_context(user_scans, scan_findings or {})

    messages = [{"role": "system", "content": system_content}]

    # Add conversation history (last 20 messages max to stay within limits)
    for msg in history[-20:]:
        if msg.get("role") in ("user", "assistant") and msg.get("content"):
            messages.append({"role": msg["role"], "content": msg["content"]})

    messages.append({"role": "user", "content": message})

    caller = CHAT_CALLERS[provider]
    try:
        return caller(messages, api_key)
    except Exception as exc:
        logger.error("Chat %s error: %s", provider, exc)
        raise ValueError(f"AI service error: {exc}") from exc
