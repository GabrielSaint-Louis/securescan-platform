"""AI auto-fix service with multi-provider support (Gemini, OpenAI, Anthropic).

Generates code fix suggestions for detected vulnerabilities.
"""

import json
import logging
import os

from django.conf import settings
from django.utils import timezone

logger = logging.getLogger(__name__)

SUPPORTED_PROVIDERS = ("groq", "gemini", "openai", "anthropic")

FIX_PROMPT_LINES = """\
You are a senior security engineer. A static analysis tool found a vulnerability.

**Tool:** {tool}
**Rule:** {rule_id}
**Severity:** {severity}
**OWASP Category:** {owasp_category}
**Title:** {title}
**Description:** {description}
**File:** {file_path} (lines {line_start}–{line_end})

**Vulnerable code (lines {line_start}–{line_end} that you must fix):**
```
{code_snippet}
```

{file_context}

CRITICAL RULES — read carefully:
1. "fixed_code" replaces lines {line_start}–{line_end} EXACTLY. The original has {line_count} line(s).
2. Return ONLY the fixed version of those {line_count} line(s). NOT the whole function, NOT surrounding code.
3. Your output must have roughly the same number of lines ({line_count}). A 1-line vuln = 1-line fix.
4. Keep the EXACT same indentation and style. Change ONLY what is needed to fix the vulnerability.
5. Do NOT add imports, comments, or lines that were not in the original snippet.

Provide a JSON response with exactly these keys:
- "fixed_code": the replacement code for lines {line_start}–{line_end} ONLY ({line_count} line(s)).
- "explanation": a concise explanation (2-4 sentences) of what was wrong and how the fix addresses it.
- "is_false_positive": boolean — set to true ONLY if the code is actually safe and the tool incorrectly flagged it.
{language_instruction}
Respond ONLY with valid JSON, no markdown fences.
"""

FIX_PROMPT_FULL_FILE = """\
You are a senior security engineer. A static analysis tool found a vulnerability.

**Tool:** {tool}
**Rule:** {rule_id}
**Severity:** {severity}
**OWASP Category:** {owasp_category}
**Title:** {title}
**Description:** {description}
**File:** {file_path}

**Current full file content:**
```
{full_file_content}
```

CRITICAL RULES for "fixed_code":
- Return the ENTIRE file content with the vulnerability fixed.
- Do NOT return only the changed lines — return the COMPLETE file so it can be written as-is.
- Keep everything else in the file exactly the same. Only change what is necessary to fix the vulnerability.
- Preserve all formatting, indentation, and comments.
- For dependency vulnerabilities (package.json, requirements.txt, composer.json, etc.):
  UPDATE the version of the vulnerable package to the latest secure version directly in the dependencies.
  Do NOT just add "overrides" or "resolutions" — change the actual version number.
  If the vulnerable package is a transitive dependency, update the parent package that pulls it in.

Respond using this EXACT format with delimiters (NOT JSON):

===EXPLANATION_START===
A concise explanation (2-4 sentences) of what was wrong and how the fix addresses it.{language_instruction}
===EXPLANATION_END===
===FALSE_POSITIVE===
false
===FIXED_CODE_START===
The COMPLETE fixed file content here.
===FIXED_CODE_END===
"""


def _read_exact_lines(workspace_path: str, file_path: str, line_start: int | None, line_end: int | None) -> str | None:
    """Read the exact vulnerable lines from the source file."""
    if not workspace_path or not file_path or not line_start or line_start <= 0:
        return None
    full_path = os.path.join(workspace_path, file_path)
    if not os.path.isfile(full_path):
        return None
    try:
        with open(full_path, encoding="utf-8", errors="replace") as f:
            all_lines = f.readlines()
        start = line_start - 1
        end = line_end or line_start
        return "".join(all_lines[start:end])
    except OSError:
        return None


def _read_file_context(workspace_path: str, file_path: str, line_start: int | None) -> str:
    """Read surrounding context from the source file if available."""
    if not workspace_path or not file_path:
        return ""
    full_path = os.path.join(workspace_path, file_path)
    if not os.path.isfile(full_path):
        return ""
    try:
        with open(full_path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        if line_start and line_start > 1:
            start = max(0, line_start - 15)
            end = min(len(lines), line_start + 25)
            context_lines = lines[start:end]
            return "**Surrounding file context (lines {}-{}):**\n```\n{}```".format(
                start + 1, end, "".join(context_lines)
            )
        return "**File beginning:**\n```\n{}```".format("".join(lines[:60]))
    except OSError:
        return ""


def _read_full_file(workspace_path: str, file_path: str) -> str:
    """Read the entire source file content."""
    if not workspace_path or not file_path:
        return ""
    full_path = os.path.join(workspace_path, file_path)
    if not os.path.isfile(full_path):
        return ""
    try:
        with open(full_path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _build_prompt(finding, lang: str = "en") -> str:
    """Build the fix prompt from a finding.

    Uses line-based prompt when line info is available, full-file prompt otherwise
    (e.g. dependency vulnerabilities detected by pip-audit/npm-audit).
    """
    workspace_path = getattr(finding.scan, "workspace_path", "")

    from .owasp_mapper import get_owasp_label  # noqa: PLC0415

    lang_names = {"en": "English", "fr": "French", "es": "Spanish", "de": "German", "it": "Italian"}
    lang_name = lang_names.get(lang or "en", lang or "English")
    language_instruction = f'\nIMPORTANT: Write the "explanation" value in {lang_name}. Keep "fixed_code" as code only.'
    owasp_label = f"{finding.owasp_category} — {get_owasp_label(finding.owasp_category)}"

    has_line_info = finding.line_start and finding.line_start > 0
    # SCA findings (npm_audit, pip_audit, composer_audit) should always use the
    # full-file prompt even when line_start is set — the AI needs the full manifest
    # context (package.json, requirements.txt) to produce a correct version bump.
    is_sca = finding.tool in ("npm_audit", "pip_audit", "composer_audit")

    if has_line_info and not is_sca:
        file_context = _read_file_context(workspace_path, finding.file_path, finding.line_start)
        le = finding.line_end or finding.line_start
        line_count = le - finding.line_start + 1
        return FIX_PROMPT_LINES.format(
            tool=finding.tool,
            rule_id=finding.rule_id,
            severity=finding.severity,
            owasp_category=owasp_label,
            title=finding.title,
            description=finding.description,
            file_path=finding.file_path,
            line_start=finding.line_start,
            line_end=le,
            line_count=line_count,
            code_snippet=finding.code_snippet or "(no snippet available)",
            file_context=file_context,
            language_instruction=language_instruction,
        )
    else:
        full_content = _read_full_file(workspace_path, finding.file_path)
        if not full_content:
            full_content = finding.code_snippet or "(file not available)"
        return FIX_PROMPT_FULL_FILE.format(
            tool=finding.tool,
            rule_id=finding.rule_id,
            severity=finding.severity,
            owasp_category=owasp_label,
            title=finding.title,
            description=finding.description,
            file_path=finding.file_path,
            full_file_content=full_content,
            language_instruction=language_instruction,
        )


def _parse_delimiter_response(text: str) -> dict | None:
    """Try to parse a delimiter-based response (used for full-file fixes)."""
    if "===FIXED_CODE_START===" not in text:
        return None

    import re as _re  # noqa: PLC0415

    explanation = ""
    m = _re.search(r"===EXPLANATION_START===\s*\n(.*?)\n\s*===EXPLANATION_END===", text, _re.DOTALL)
    if m:
        explanation = m.group(1).strip()

    is_fp = False
    m = _re.search(r"===FALSE_POSITIVE===\s*\n\s*(true|false)", text, _re.IGNORECASE)
    if m:
        is_fp = m.group(1).strip().lower() == "true"

    m = _re.search(r"===FIXED_CODE_START===\s*\n(.*?)\n\s*===FIXED_CODE_END===", text, _re.DOTALL)
    if not m:
        return None
    fixed_code = m.group(1)
    # Strip markdown fences the AI sometimes wraps around the code
    if fixed_code.startswith("```"):
        fixed_code = fixed_code.split("\n", 1)[1] if "\n" in fixed_code else fixed_code[3:]
    if fixed_code.rstrip().endswith("```"):
        fixed_code = fixed_code.rstrip()[:-3].rstrip()

    return {
        "fixed_code": fixed_code,
        "explanation": explanation,
        "is_false_positive": is_fp,
    }


def _trim_overlong_fix(
    fixed_code: str,
    original_snippet: str,
    line_start: int | None,
    line_end: int | None,
    workspace_path: str = "",
    file_path: str = "",
) -> str:
    """Trim an AI fix that returned more code than the original vulnerable lines.

    Two common LLM mistakes:
    1. Returns the entire surrounding function instead of just the target lines.
    2. Returns the fix PLUS the lines that follow in the file (duplicates).

    This function detects both and strips the extra lines.
    """
    if not line_start or not original_snippet:
        return fixed_code

    fix_lines = fixed_code.strip().split("\n")
    expected = (line_end or line_start) - line_start + 1

    # --- Strategy 1: Strip trailing lines that duplicate what follows in the file ---
    # Always try this, even if fix_lines <= expected (AI might replace 4 lines with
    # 2 real fix lines + 2 duplicated context lines = same count but still wrong)
    if workspace_path and file_path and len(fix_lines) > 1:
        try:
            full_path = os.path.join(workspace_path, file_path)
            with open(full_path, encoding="utf-8", errors="replace") as f:
                all_file_lines = f.readlines()
            # Lines that come AFTER the vulnerable block in the file
            after_idx = (line_end or line_start)  # 1-indexed end → next line
            after_lines = [l.rstrip("\n") for l in all_file_lines[after_idx:after_idx + 20]]

            # Walk backwards from fix tail — strip lines that match the file's subsequent lines
            if after_lines:
                while len(fix_lines) > 1:
                    tail = fix_lines[-1].rstrip()
                    # Check if this tail line matches any of the next few file lines
                    matched = False
                    for al in after_lines:
                        if tail == al.rstrip():
                            matched = True
                            break
                    if matched:
                        fix_lines.pop()
                    else:
                        break
        except OSError:
            pass

    # If trimming brought us to a reasonable size, return
    if len(fix_lines) <= max(expected + 3, expected * 2):
        return "\n".join(fix_lines)

    # --- Strategy 2: Fix is still way too long — hard trim ---
    orig_lines = original_snippet.strip().split("\n")
    if not orig_lines:
        return "\n".join(fix_lines[:expected])

    first_orig = orig_lines[0]
    indent = len(first_orig) - len(first_orig.lstrip())

    # Find where the actual fix starts by matching indentation level
    best_start = None
    for i, fl in enumerate(fix_lines):
        if not fl.strip():
            continue
        fl_indent = len(fl) - len(fl.lstrip())
        if abs(fl_indent - indent) <= 1:
            if best_start is None:
                best_start = i

    if best_start is not None:
        trimmed = fix_lines[best_start:best_start + expected]
        if trimmed:
            return "\n".join(trimmed)

    return "\n".join(fix_lines[:expected])


def _fix_indentation(fixed_code: str, original_snippet: str) -> str:
    """Re-align the indentation of the AI fix to match the original code.

    LLMs often strip leading whitespace or use different indentation.
    This detects the original indent and adjusts the fix to match.
    """
    if not original_snippet or not fixed_code:
        return fixed_code

    orig_lines = original_snippet.split("\n")
    fix_lines = fixed_code.split("\n")

    # Find the indentation of the first non-empty original line
    orig_indent = 0
    for line in orig_lines:
        if line.strip():
            orig_indent = len(line) - len(line.lstrip())
            break

    # Find the indentation of the first non-empty fix line
    fix_indent = 0
    for line in fix_lines:
        if line.strip():
            fix_indent = len(line) - len(line.lstrip())
            break

    diff = orig_indent - fix_indent
    if diff == 0:
        return fixed_code

    result = []
    for line in fix_lines:
        if not line.strip():
            result.append(line)
        elif diff > 0:
            result.append(" " * diff + line)
        else:
            # Remove indentation, but never go negative
            remove = min(-diff, len(line) - len(line.lstrip()))
            result.append(line[remove:])

    return "\n".join(result)


def _extract_json_regex(text: str) -> dict | None:
    """Regex fallback to extract fixed_code/explanation from malformed JSON.

    Groq (LLama) often returns JSON with unescaped newlines inside strings,
    which breaks json.loads.  This extracts the values by matching the key
    patterns directly.
    """
    import re as _re  # noqa: PLC0415

    # Extract "fixed_code": "..." — value may span multiple lines
    m = _re.search(
        r'"fixed_code"\s*:\s*"(.*?)"(?=\s*,\s*"|\s*\})',
        text,
        _re.DOTALL,
    )
    if not m:
        # Try single-quoted or triple-backtick wrapped code
        m = _re.search(
            r'"fixed_code"\s*:\s*"(.*?)"\s*[,}]',
            text,
            _re.DOTALL,
        )
    fixed_code = m.group(1) if m else ""
    # Unescape JSON escape sequences
    if fixed_code:
        fixed_code = fixed_code.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')

    m = _re.search(
        r'"explanation"\s*:\s*"(.*?)"(?=\s*,\s*"|\s*\})',
        text,
        _re.DOTALL,
    )
    explanation = m.group(1).replace("\\n", "\n").replace('\\"', '"') if m else ""

    m = _re.search(r'"is_false_positive"\s*:\s*(true|false)', text, _re.IGNORECASE)
    is_fp = m.group(1).lower() == "true" if m else False

    if not fixed_code and not explanation:
        return None

    return {
        "fixed_code": fixed_code,
        "explanation": explanation,
        "is_false_positive": is_fp,
    }


def _parse_ai_response(text: str) -> dict:
    """Parse AI response, supporting both delimiter format and JSON format."""
    text = text.strip()

    # Try delimiter format first (used for full-file fixes)
    delim_result = _parse_delimiter_response(text)
    if delim_result:
        return delim_result

    # Strip markdown fences
    if text.startswith("```"):
        first_line, _, rest = text.partition("\n")
        text = rest if rest else text[3:]
        if text.endswith("```"):
            text = text[:-3].strip()

    # Try to extract JSON object if there's surrounding text
    if not text.startswith("{"):
        start = text.find("{")
        if start != -1:
            text = text[start:]
    if not text.endswith("}"):
        end = text.rfind("}")
        if end != -1:
            text = text[: end + 1]

    # Use strict=False to tolerate control characters (tabs, newlines)
    # inside JSON strings — common in AI responses containing code.
    try:
        result = json.loads(text, strict=False)
    except json.JSONDecodeError:
        # LLMs sometimes produce invalid JSON with unescaped backslashes in code.
        # Escape lone backslashes and retry.
        import re as _re  # noqa: PLC0415
        text_escaped = _re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', text)
        try:
            result = json.loads(text_escaped, strict=False)
        except json.JSONDecodeError:
            # Final fallback: regex extraction for badly formed JSON
            # (e.g. Groq putting literal newlines inside JSON strings)
            regex_result = _extract_json_regex(text)
            if regex_result:
                return regex_result
            raise

    fixed_code = result.get("fixed_code", "")
    if isinstance(fixed_code, list):
        fixed_code = "\n".join(str(line) for line in fixed_code)
    elif isinstance(fixed_code, dict):
        fixed_code = json.dumps(fixed_code, indent=2)

    return {
        "fixed_code": fixed_code,
        "explanation": result.get("explanation", ""),
        "is_false_positive": result.get("is_false_positive", False),
    }


# ---------------------------------------------------------------------------
# Provider adapters
# ---------------------------------------------------------------------------

_SYSTEM_MSG = (
    "You are a code security fixer. Return ONLY the minimal fix for the exact lines specified. "
    "Never return surrounding code, function signatures, or imports that were not in the original snippet. "
    "A 1-line vulnerability = 1-line fix. A 3-line vulnerability = ~3-line fix."
)


def _call_groq(prompt: str, api_key: str) -> str:
    """Call Groq (LLama 3.3) and return raw text response."""
    from openai import OpenAI  # noqa: PLC0415

    client = OpenAI(api_key=api_key, base_url="https://api.groq.com/openai/v1")
    response = client.chat.completions.create(
        model=getattr(settings, "GROQ_MODEL", "llama-3.3-70b-versatile"),
        messages=[
            {"role": "system", "content": _SYSTEM_MSG},
            {"role": "user", "content": prompt},
        ],
        temperature=0.2,
    )
    return response.choices[0].message.content


def _call_gemini(prompt: str, api_key: str) -> str:
    """Call Google Gemini and return raw text response."""
    import google.generativeai as genai  # noqa: PLC0415

    genai.configure(api_key=api_key)
    model = genai.GenerativeModel(settings.GEMINI_MODEL)
    response = model.generate_content(prompt)
    return response.text


def _call_openai(prompt: str, api_key: str) -> str:
    """Call OpenAI API and return raw text response."""
    from openai import OpenAI  # noqa: PLC0415

    client = OpenAI(api_key=api_key)
    response = client.chat.completions.create(
        model=getattr(settings, "OPENAI_MODEL", "gpt-4o"),
        messages=[
            {"role": "system", "content": _SYSTEM_MSG},
            {"role": "user", "content": prompt},
        ],
        temperature=0.2,
    )
    return response.choices[0].message.content


def _call_anthropic(prompt: str, api_key: str) -> str:
    """Call Anthropic Claude API and return raw text response."""
    import anthropic  # noqa: PLC0415

    client = anthropic.Anthropic(api_key=api_key)
    response = client.messages.create(
        model=getattr(settings, "ANTHROPIC_MODEL", "claude-sonnet-4-20250514"),
        max_tokens=2048,
        messages=[{"role": "user", "content": prompt}],
    )
    return response.content[0].text


PROVIDER_CALLERS = {
    "groq": _call_groq,
    "gemini": _call_gemini,
    "openai": _call_openai,
    "anthropic": _call_anthropic,
}


def get_api_key_for_provider(provider: str, keys: dict) -> str:
    """Extract the correct API key from a keys dict based on provider name."""
    key_map = {
        "groq": "groq_api_key",
        "gemini": "gemini_api_key",
        "openai": "openai_api_key",
        "anthropic": "anthropic_api_key",
    }
    return keys.get(key_map.get(provider, ""), "")


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def generate_fix(finding, lang: str = "en", provider: str = "gemini", api_key: str = "", force: bool = False) -> dict:
    """Generate an AI fix for a finding using the specified provider.

    Returns dict with keys: fixed_code, fix_explanation, original_code, file_path, line_start, cached.
    """
    # Return cached fix if available (unless force regeneration)
    if finding.fix_generated_at and not force:
        return {
            "fixed_code": finding.fixed_code,
            "fix_explanation": finding.fix_explanation,
            "original_code": finding.code_snippet,
            "file_path": finding.file_path,
            "line_start": finding.line_start,
            "cached": True,
        }

    # Try deterministic pattern fix first (no API needed)
    from .pattern_fixer import try_pattern_fix  # noqa: PLC0415

    pattern_result = try_pattern_fix(finding, lang=lang)
    if pattern_result:
        finding.fixed_code = pattern_result["fixed_code"]
        finding.fix_explanation = pattern_result["fix_explanation"]
        finding.fix_generated_at = timezone.now()
        finding.save(update_fields=["fixed_code", "fix_explanation", "fix_generated_at"])
        return pattern_result

    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f"Unsupported AI provider: {provider}. Choose from: {', '.join(SUPPORTED_PROVIDERS)}")

    # Groq uses server-side key — no user key required
    if not api_key and provider == "groq":
        api_key = getattr(settings, "GROQ_API_KEY", "")

    if not api_key:
        provider_labels = {"groq": "Groq", "gemini": "Gemini", "openai": "OpenAI", "anthropic": "Anthropic"}
        label = provider_labels.get(provider, provider)
        raise ValueError(f"No {label} API key configured. Add yours in Settings.")

    prompt = _build_prompt(finding, lang=lang)
    caller = PROVIDER_CALLERS[provider]

    try:
        raw_text = caller(prompt, api_key)
        result = _parse_ai_response(raw_text)
    except (json.JSONDecodeError, KeyError, AttributeError) as exc:
        logger.warning("Failed to parse %s response for finding %s: %s", provider, finding.id, exc)
        raise ValueError("Failed to parse AI response. Please try again.") from exc
    except Exception as exc:
        logger.error("%s API error for finding %s: %s", provider, finding.id, exc)
        raise ValueError(f"AI service error: {exc}") from exc

    # Post-process AI fix: trim overlong output + fix indentation
    has_line_info = finding.line_start and finding.line_start > 0
    if has_line_info and result["fixed_code"]:
        # Read the exact original lines from file for accurate comparison
        workspace_path = getattr(finding.scan, "workspace_path", "")
        original_lines_text = _read_exact_lines(workspace_path, finding.file_path, finding.line_start, finding.line_end)
        original_ref = original_lines_text or finding.code_snippet or ""

        result["fixed_code"] = _trim_overlong_fix(
            result["fixed_code"],
            original_ref,
            finding.line_start,
            finding.line_end,
            workspace_path=workspace_path,
            file_path=finding.file_path,
        )
        result["fixed_code"] = _fix_indentation(result["fixed_code"], original_ref)

    # Cache on the finding
    finding.fixed_code = result["fixed_code"]
    finding.fix_explanation = result["explanation"]
    finding.fix_generated_at = timezone.now()
    update_fields = ["fixed_code", "fix_explanation", "fix_generated_at"]

    if result["is_false_positive"]:
        finding.status = "false_positive"
        update_fields.append("status")

    finding.save(update_fields=update_fields)

    return {
        "fixed_code": result["fixed_code"],
        "fix_explanation": result["explanation"],
        "original_code": finding.code_snippet,
        "file_path": finding.file_path,
        "line_start": finding.line_start,
        "cached": False,
        "is_false_positive": result["is_false_positive"],
    }
