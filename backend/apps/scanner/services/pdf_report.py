"""PDF/HTML report generation using WeasyPrint."""

from collections import defaultdict
from io import BytesIO

from django.template.loader import render_to_string
from django.utils import timezone
from weasyprint import HTML

from .owasp_mapper import OWASP_CATEGORIES, get_owasp_recommendation

TOOL_NAMES = {
    "semgrep": "Semgrep",
    "bandit": "Bandit",
    "trufflehog": "TruffleHog",
    "eslint": "ESLint Security",
    "npm_audit": "npm audit",
    "pip_audit": "pip-audit",
    "composer_audit": "Composer Audit",
    "infra_scanner": "Infrastructure Scanner",
    "nmap": "Nmap",
    "sslyze": "SSLyze",
    "nuclei": "Nuclei",
    "dast": "DAST Module",
    "zap": "OWASP ZAP",
}

TOOL_PURPOSE = {
    "nmap": "Network port scanning & service detection",
    "sslyze": "SSL/TLS configuration analysis",
    "nuclei": "Known vulnerability & misconfiguration detection",
    "dast": "Dynamic application security testing",
    "zap": "Web application vulnerability scanning",
    "semgrep": "Static code pattern matching",
    "bandit": "Python security linter",
    "trufflehog": "Secret & credential detection",
    "eslint": "JavaScript/TypeScript security linting",
    "npm_audit": "Node.js dependency vulnerability audit",
    "pip_audit": "Python dependency vulnerability audit",
    "composer_audit": "PHP dependency vulnerability audit",
    "infra_scanner": "Infrastructure security scanning",
}

# Ordered A01–A10
OWASP_ORDER = ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"]


def build_report_context(scan) -> dict:
    """Build the template context shared by both PDF and HTML report generation."""
    findings = list(scan.findings.all().order_by("owasp_category", "severity", "file_path"))

    # Project name
    if scan.source_type == "dast":
        project_name = scan.workspace_path or scan.source_url or "DAST Scan"
    elif scan.source_url:
        project_name = scan.source_url.rstrip("/").rstrip(".git").split("/")[-1]
    else:
        project_name = scan.source_type.upper() + " Upload"

    # Duration
    if scan.completed_at and scan.created_at:
        duration = int((scan.completed_at - scan.created_at).total_seconds())
    else:
        duration = 0

    # Languages
    langs = [lang for lang in (scan.detected_languages or []) if lang != "any"]
    languages = ", ".join(lang.capitalize() for lang in langs) or "N/A"

    # --- OWASP overview (bar chart data) ---
    owasp_counts = defaultdict(lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0})
    for f in findings:
        cat = f.owasp_category if f.owasp_category in OWASP_CATEGORIES else "UNK"
        if cat == "UNK":
            continue
        owasp_counts[cat]["total"] += 1
        if f.severity in ("critical", "high", "medium", "low"):
            owasp_counts[cat][f.severity] += 1

    max_total = max((c["total"] for c in owasp_counts.values()), default=1) or 1

    owasp_overview = []
    for code in OWASP_ORDER:
        counts = owasp_counts.get(code, {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0})
        total = counts["total"] or 1  # avoid div by zero in pct calc
        scale = (counts["total"] / max_total) * 100  # scale bar to max category
        owasp_overview.append({
            "code": code,
            "name": OWASP_CATEGORIES[code],
            "total": counts["total"],
            "critical": counts["critical"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
            "critical_pct": (counts["critical"] / total) * scale if counts["total"] else 0,
            "high_pct": (counts["high"] / total) * scale if counts["total"] else 0,
            "medium_pct": (counts["medium"] / total) * scale if counts["total"] else 0,
            "low_pct": (counts["low"] / total) * scale if counts["total"] else 0,
        })

    # --- OWASP detailed findings grouped ---
    owasp_grouped = defaultdict(list)
    for f in findings:
        cat = f.owasp_category if f.owasp_category in OWASP_CATEGORIES else "UNK"
        owasp_grouped[cat].append(f)

    # Sort within each group: critical first
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for cat_findings in owasp_grouped.values():
        cat_findings.sort(key=lambda f: severity_order.get(f.severity, 5))

    owasp_findings = []
    for code in OWASP_ORDER:
        if code in owasp_grouped:
            owasp_findings.append({
                "code": code,
                "name": OWASP_CATEGORIES[code],
                "findings": owasp_grouped[code],
                "recommendation": get_owasp_recommendation(code),
            })
    # Add UNK at the end if any
    if "UNK" in owasp_grouped:
        owasp_findings.append({
            "code": "—",
            "name": "Uncategorized",
            "findings": owasp_grouped["UNK"],
            "recommendation": "",
        })

    # --- Tool summary ---
    tool_data = defaultdict(lambda: {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
    for f in findings:
        tool_data[f.tool]["total"] += 1
        if f.severity in tool_data[f.tool]:
            tool_data[f.tool][f.severity] += 1

    tool_summary = []
    for tool, counts in sorted(tool_data.items(), key=lambda x: x[1]["total"], reverse=True):
        tool_summary.append({"name": TOOL_NAMES.get(tool, tool), **counts})

    return {
        "scan": scan,
        "project_name": project_name,
        "languages": languages,
        "duration": duration,
        "generated_at": timezone.now(),
        "owasp_overview": owasp_overview,
        "owasp_findings": owasp_findings,
        "tool_summary": tool_summary,
    }


def render_report_html(scan) -> str:
    """Render the HTML report string for a scan."""
    context = build_report_context(scan)
    return render_to_string("scanner/report.html", context)


def generate_report_pdf(scan) -> bytes:
    """Generate a PDF security audit report for a scan and return PDF bytes."""
    html_string = render_report_html(scan)
    pdf_buffer = BytesIO()
    HTML(string=html_string).write_pdf(pdf_buffer)
    return pdf_buffer.getvalue()


# ---------------------------------------------------------------------------
# Pentest Report (PWN / DAST scans)
# ---------------------------------------------------------------------------

def build_pentest_report_context(scan) -> dict:
    """Build context for the pentest report template, tailored for PWN/DAST scans."""
    findings = list(scan.findings.all().order_by("severity", "owasp_category", "file_path"))

    # Target / project name
    if scan.source_url:
        target_url = scan.source_url
    elif scan.workspace_path:
        target_url = scan.workspace_path
    else:
        target_url = scan.source_type.upper() + " Scan"

    # Duration
    if scan.completed_at and scan.created_at:
        duration = int((scan.completed_at - scan.created_at).total_seconds())
    else:
        duration = 0

    # Overall risk rating based on most severe finding
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    if scan.critical_count and scan.critical_count > 0:
        overall_risk = "critical"
    elif scan.high_count and scan.high_count > 0:
        overall_risk = "high"
    elif scan.medium_count and scan.medium_count > 0:
        overall_risk = "medium"
    else:
        overall_risk = "low"

    # Top 5 most critical findings
    sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.severity, 5))
    top_findings = sorted_findings[:5]

    # --- OWASP overview (same logic as SAST report) ---
    owasp_counts = defaultdict(lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0})
    for f in findings:
        cat = f.owasp_category if f.owasp_category in OWASP_CATEGORIES else "UNK"
        if cat == "UNK":
            continue
        owasp_counts[cat]["total"] += 1
        if f.severity in ("critical", "high", "medium", "low"):
            owasp_counts[cat][f.severity] += 1

    max_total = max((c["total"] for c in owasp_counts.values()), default=1) or 1

    owasp_overview = []
    for code in OWASP_ORDER:
        counts = owasp_counts.get(code, {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0})
        total = counts["total"] or 1
        scale = (counts["total"] / max_total) * 100
        owasp_overview.append({
            "code": code,
            "name": OWASP_CATEGORIES[code],
            "total": counts["total"],
            "critical": counts["critical"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
            "critical_pct": (counts["critical"] / total) * scale if counts["total"] else 0,
            "high_pct": (counts["high"] / total) * scale if counts["total"] else 0,
            "medium_pct": (counts["medium"] / total) * scale if counts["total"] else 0,
            "low_pct": (counts["low"] / total) * scale if counts["total"] else 0,
        })

    # --- Tool summary with purpose ---
    tool_data = defaultdict(lambda: {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
    for f in findings:
        tool_data[f.tool]["total"] += 1
        if f.severity in tool_data[f.tool]:
            tool_data[f.tool][f.severity] += 1

    tool_summary = []
    for tool, counts in sorted(tool_data.items(), key=lambda x: x[1]["total"], reverse=True):
        tool_summary.append({
            "name": TOOL_NAMES.get(tool, tool),
            "purpose": TOOL_PURPOSE.get(tool, "Security analysis"),
            **counts,
        })

    # --- Findings grouped by severity, then by tool ---
    severity_labels = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}
    severity_grouped = defaultdict(list)
    for f in findings:
        severity_grouped[f.severity].append(f)

    # Attach OWASP recommendation to each finding for template
    for f in findings:
        cat = f.owasp_category if f.owasp_category in OWASP_CATEGORIES else None
        f.owasp_recommendation = get_owasp_recommendation(cat) if cat else ""

    severity_groups = []
    for sev in ["critical", "high", "medium", "low", "info"]:
        group_findings = severity_grouped.get(sev, [])
        if group_findings:
            # Sort within group by tool
            group_findings.sort(key=lambda f: f.tool)
            severity_groups.append({
                "severity": sev,
                "label": severity_labels.get(sev, sev.capitalize()),
                "findings": group_findings,
            })

    # Safe total for widthratio (avoid div by zero)
    total_findings_safe = scan.total_findings if scan.total_findings else 1

    return {
        "scan": scan,
        "target_url": target_url,
        "duration": duration,
        "overall_risk": overall_risk,
        "top_findings": top_findings,
        "owasp_overview": owasp_overview,
        "tool_summary": tool_summary,
        "severity_groups": severity_groups,
        "total_findings_safe": total_findings_safe,
        "generated_at": timezone.now(),
    }


def generate_pentest_report_pdf(scan) -> bytes:
    """Generate a professional pentest PDF report for PWN/DAST scans."""
    context = build_pentest_report_context(scan)
    html_string = render_to_string("scanner/pentest_report.html", context)
    pdf_buffer = BytesIO()
    HTML(string=html_string).write_pdf(pdf_buffer)
    return pdf_buffer.getvalue()
