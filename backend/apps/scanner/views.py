import json
import logging

from django.db.models import Avg, Count, Max, Sum
from django.db.models.functions import TruncDate, TruncWeek
from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema, extend_schema_view
from rest_framework import serializers as drf_serializers
from rest_framework.decorators import api_view, throttle_classes
from rest_framework.decorators import permission_classes as perm_classes
from rest_framework.generics import ListAPIView, ListCreateAPIView, RetrieveAPIView, RetrieveDestroyAPIView
from rest_framework.pagination import PageNumberPagination
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle

logger = logging.getLogger(__name__)

from .models import Finding, Scan
from .serializers import FindingSerializer, FindingUpdateSerializer, ScanCreateSerializer, ScanStatusSerializer


class AIFixThrottle(ScopedRateThrottle):
    scope = "ai_fix"


class AIPocThrottle(ScopedRateThrottle):
    scope = "ai_poc"


class AIChatThrottle(ScopedRateThrottle):
    scope = "ai_chat"


class ReportThrottle(ScopedRateThrottle):
    scope = "report"


class FindingPagination(PageNumberPagination):
    page_size = 50
    page_size_query_param = "page_size"
    max_page_size = 200


@api_view(["GET"])
@extend_schema(tags=["Dashboard"], summary="Health check", responses={200: OpenApiResponse(description="Service status")})
def health(request):
    return Response({"status": "ok", "app": "scanner"})


@api_view(["GET"])
@perm_classes([IsAuthenticated])
@extend_schema(tags=["Dashboard"], summary="OWASP Top 10 chart data", description="Returns OWASP 2025 distribution stacked by severity for all user scans.")
def owasp_chart_data(request):
    """GET /api/scanner/owasp-chart/ — OWASP 2025 distribution (stacked by severity) for all user scans."""
    from django.db.models import Count  # noqa: PLC0415

    owasp_labels = {
        "A01": "A01 Access Control",
        "A02": "A02 Misconfiguration",
        "A03": "A03 Supply Chain",
        "A04": "A04 Cryptographic",
        "A05": "A05 Injection",
        "A06": "A06 Insecure Design",
        "A07": "A07 Auth Failures",
        "A08": "A08 Integrity",
        "A09": "A09 Logging",
        "A10": "A10 Exceptions",
    }

    counts = (
        Finding.objects
        .filter(scan__user=request.user, scan__status="completed", owasp_category__in=list(owasp_labels))
        .exclude(status="false_positive")
        .values("owasp_category", "severity")
        .annotate(count=Count("id"))
    )

    data: dict[str, dict] = {
        code: {"name": label, "critical": 0, "high": 0, "medium": 0, "low": 0}
        for code, label in owasp_labels.items()
    }
    for row in counts:
        cat = row["owasp_category"]
        sev = row["severity"]
        if sev in ("critical", "high", "medium", "low"):
            data[cat][sev] = row["count"]

    return Response(list(data.values()))


@api_view(["GET"])
@perm_classes([IsAuthenticated])
@extend_schema(tags=["Dashboard"], summary="Dashboard statistics", description="Aggregate stats for the current user: total scans, findings, scores.")
def dashboard_stats(request):
    """GET /api/scanner/stats/ — Aggregate stats for the current user's dashboard."""
    qs = Scan.objects.filter(user=request.user)

    completed = qs.filter(status="completed")
    aggregates = completed.aggregate(
        total_findings=Sum("total_findings"),
        total_critical=Sum("critical_count"),
        total_high=Sum("high_count"),
        total_medium=Sum("medium_count"),
        total_low=Sum("low_count"),
        avg_score=Avg("security_score"),
        max_cvss=Max("cvss_max_score"),
    )

    # Compute score trend from the 2 most recent completed scans
    recent_two = list(
        completed.order_by("-completed_at", "-created_at")
        .values_list("security_score", flat=True)[:2]
    )
    last_scan_score = recent_two[0] if len(recent_two) >= 1 and recent_two[0] is not None else None
    previous_scan_score = recent_two[1] if len(recent_two) >= 2 and recent_two[1] is not None else None

    if last_scan_score is not None and previous_scan_score is not None:
        score_trend = round(last_scan_score - previous_scan_score, 1)
        trend_alert = score_trend <= -10
    else:
        score_trend = None
        trend_alert = False

    return Response({
        "total_scans": qs.count(),
        "completed_scans": completed.count(),
        "total_findings": aggregates["total_findings"] or 0,
        "total_critical": aggregates["total_critical"] or 0,
        "total_high": aggregates["total_high"] or 0,
        "total_medium": aggregates["total_medium"] or 0,
        "total_low": aggregates["total_low"] or 0,
        "avg_score": round(aggregates["avg_score"] or 0, 1),
        "max_cvss": aggregates["max_cvss"] or 0,
        "score_trend": score_trend,
        "trend_alert": trend_alert,
        "last_scan_score": last_scan_score,
        "previous_scan_score": previous_scan_score,
    })


@api_view(["GET"])
@perm_classes([IsAuthenticated])
@extend_schema(
    tags=["Dashboard"],
    summary="Security score history per repo",
    parameters=[
        OpenApiParameter(name="repo", type=str, required=False, description="Filter by repo name"),
        OpenApiParameter(name="granularity", type=str, required=False, description="day or week (default: day)"),
        OpenApiParameter(name="days", type=int, required=False, description="Number of days to look back (default: 90)"),
    ],
)
def score_history(request):
    """GET /api/scanner/score-history/ — Security score evolution over time, grouped by repo."""
    from datetime import timedelta  # noqa: PLC0415

    from django.utils import timezone  # noqa: PLC0415

    repo_filter = request.query_params.get("repo", "")
    granularity = request.query_params.get("granularity", "day")
    days = min(int(request.query_params.get("days", "90")), 365)

    since = timezone.now() - timedelta(days=days)
    qs = Scan.objects.filter(
        user=request.user,
        status="completed",
        security_score__isnull=False,
        created_at__gte=since,
    )

    if repo_filter:
        qs = qs.filter(github_repo_full_name__icontains=repo_filter)

    trunc_fn = TruncWeek if granularity == "week" else TruncDate

    def _repo_name_from_url(url):
        """Extract 'owner/repo' from a git clone URL."""
        if not url:
            return ""
        clean = url.rstrip("/").removesuffix(".git")
        parts = clean.split("/")
        if len(parts) >= 2:
            return f"{parts[-2]}/{parts[-1]}"
        return parts[-1] if parts else ""

    # Build per-repo time series — each scan is a data point
    scans = (
        qs.values("id", "github_repo_full_name", "source_url", "security_score", "created_at")
        .order_by("created_at")
    )

    series = {}
    for scan_row in scans:
        repo_name = scan_row["github_repo_full_name"] or _repo_name_from_url(scan_row["source_url"]) or "Uploaded"
        if repo_name not in series:
            series[repo_name] = []
        series[repo_name].append({
            "date": scan_row["created_at"].strftime("%Y-%m-%dT%H:%M"),
            "score": round(scan_row["security_score"], 1),
        })

    # Summary per repo
    summary = {}
    for repo_name, points in series.items():
        scores = [p["score"] for p in points]
        total_scans = len(points)
        latest = scores[-1] if scores else 0
        first = scores[0] if scores else 0
        delta = round(latest - first, 1)
        trend = "improving" if delta > 1 else "declining" if delta < -1 else "stable"
        summary[repo_name] = {
            "best_score": max(scores) if scores else 0,
            "worst_score": min(scores) if scores else 0,
            "avg_score": round(sum(scores) / len(scores), 1) if scores else 0,
            "latest_score": latest,
            "trend": trend,
            "delta": delta,
            "total_scans": total_scans,
        }

    return Response({
        "repos": list(series.keys()),
        "series": series,
        "summary": summary,
    })


@api_view(["GET"])
@perm_classes([IsAuthenticated])
@extend_schema(tags=["Dashboard"], summary="Top vulnerable files")
def top_vulnerable_files(request):
    """GET /api/scanner/top-files/ — Top 5 most vulnerable files across user's scans."""
    files = (
        Finding.objects.filter(scan__user=request.user, scan__status="completed")
        .exclude(status="false_positive")
        .values("file_path")
        .annotate(count=Count("id"))
        .order_by("-count")[:5]
    )
    return Response(list(files))


class ScanCreateThrottle(ScopedRateThrottle):
    """Only throttle POST (scan creation), not GET (listing)."""
    scope = "scan_create"

    def allow_request(self, request, view):
        if request.method != "POST":
            return True
        return super().allow_request(request, view)


class ScanListCreateView(ListCreateAPIView):
    """GET  /api/scanner/scans/ — List current user's scans, newest first.
    POST /api/scanner/scans/ — Create a new scan job.
    """

    permission_classes = [IsAuthenticated]
    parser_classes = [MultiPartParser, FormParser, JSONParser]
    throttle_classes = [ScanCreateThrottle]

    def get_queryset(self):
        return Scan.objects.filter(user=self.request.user)

    def get_serializer_class(self):
        if self.request.method == "POST":
            return ScanCreateSerializer
        return ScanStatusSerializer

    def perform_create(self, serializer):
        instance = serializer.save(user=self.request.user, status="pending")

        if instance.source_type == "pwn":
            from .tasks.pwn_orchestrator import orchestrate_pwn_scan  # noqa: PLC0415

            result = orchestrate_pwn_scan.delay(str(instance.id))
        elif instance.source_type == "dast":
            from .tasks.dast_orchestrator import orchestrate_dast_scan  # noqa: PLC0415

            result = orchestrate_dast_scan.delay(str(instance.id))
        else:
            # Local import to avoid circular dependency between views and tasks
            from .tasks import orchestrate_scan  # noqa: PLC0415

            result = orchestrate_scan.delay(str(instance.id))

        instance.celery_task_id = result.id
        instance.save(update_fields=["celery_task_id"])

        from apps.bounty.services import award_scan_points  # noqa: PLC0415
        award_scan_points(self.request.user, instance)


@api_view(["POST"])
@perm_classes([IsAuthenticated])
@extend_schema(tags=["Scans"], summary="Bulk delete scans")
def bulk_delete_scans(request):
    """POST /api/scanner/scans/bulk-delete/ — Delete multiple scans at once."""
    ids = request.data.get("ids", [])
    if not ids or not isinstance(ids, list):
        return Response({"detail": "A non-empty list of scan IDs is required."}, status=400)

    qs = Scan.objects.filter(id__in=ids, user=request.user)
    deleted_count, _ = qs.delete()
    return Response({"deleted": deleted_count})


class ScanDetailView(RetrieveDestroyAPIView):
    """GET    /api/scanner/scans/<uuid>/ — Retrieve scan status and results.
    DELETE /api/scanner/scans/<uuid>/ — Delete a scan and all its findings.
    """

    serializer_class = ScanStatusSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return Scan.objects.filter(user=self.request.user)


@api_view(["GET"])
@perm_classes([IsAuthenticated])
@extend_schema(tags=["Scans"], summary="OWASP chart for a scan")
def scan_owasp_chart(request, scan_id):
    """GET /api/scanner/scans/<uuid>/owasp-chart/ — OWASP 2025 breakdown for a single scan."""
    owasp_labels = {
        "A01": "A01 Access Control",
        "A02": "A02 Misconfiguration",
        "A03": "A03 Supply Chain",
        "A04": "A04 Cryptographic",
        "A05": "A05 Injection",
        "A06": "A06 Insecure Design",
        "A07": "A07 Auth Failures",
        "A08": "A08 Integrity",
        "A09": "A09 Logging",
        "A10": "A10 Exceptions",
    }

    counts = (
        Finding.objects
        .filter(scan_id=scan_id, scan__user=request.user, owasp_category__in=list(owasp_labels))
        .exclude(status="false_positive")
        .values("owasp_category", "severity")
        .annotate(count=Count("id"))
    )

    data: dict[str, dict] = {
        code: {"name": label, "critical": 0, "high": 0, "medium": 0, "low": 0}
        for code, label in owasp_labels.items()
    }
    for row in counts:
        cat = row["owasp_category"]
        sev = row["severity"]
        if sev in ("critical", "high", "medium", "low"):
            data[cat][sev] = row["count"]

    # Only return categories that have at least one finding
    result = [v for v in data.values() if v["critical"] + v["high"] + v["medium"] + v["low"] > 0]
    return Response(result)


class FindingDetailView(RetrieveAPIView):
    """GET /api/scanner/findings/<uuid>/ — Retrieve a single finding."""

    serializer_class = FindingSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return Finding.objects.filter(scan__user=self.request.user)


class FindingListView(ListAPIView):
    """GET /api/scanner/scans/<uuid>/findings/ — List findings for a scan.

    Supports ?page=N&page_size=50 pagination.
    Filters: ?severity=high|medium|low|critical  ?tool=semgrep  ?owasp=A05
    """

    serializer_class = FindingSerializer
    permission_classes = [IsAuthenticated]
    pagination_class = FindingPagination

    def get_queryset(self):
        from django.db.models import Case, IntegerField, When  # noqa: PLC0415

        scan_id = self.kwargs["scan_id"]
        qs = Finding.objects.filter(scan_id=scan_id, scan__user=self.request.user).annotate(
            severity_order=Case(
                When(severity="critical", then=0),
                When(severity="high", then=1),
                When(severity="medium", then=2),
                When(severity="low", then=3),
                When(severity="info", then=4),
                default=5,
                output_field=IntegerField(),
            )
        ).order_by("severity_order", "file_path", "line_start")

        # Exclude false positives by default
        show_all = self.request.query_params.get("show_all", "").lower() in ("true", "1")
        if not show_all:
            qs = qs.exclude(status="false_positive")

        # Optional filters
        severity = self.request.query_params.get("severity")
        tool = self.request.query_params.get("tool")
        owasp = self.request.query_params.get("owasp")
        status = self.request.query_params.get("status")
        if severity:
            qs = qs.filter(severity=severity)
        if tool:
            qs = qs.filter(tool=tool)
        if owasp:
            qs = qs.filter(owasp_category=owasp)
        if status:
            qs = qs.filter(status=status)

        return qs


@api_view(["POST"])
@perm_classes([IsAuthenticated])
@throttle_classes([AIFixThrottle])
@extend_schema(tags=["AI Fix"], summary="Generate AI fix", description="Generate an AI-powered code fix for a specific finding. Rate limited to 20/hour.")
def generate_fix(request, finding_id):
    """POST /api/scanner/findings/<uuid>/fix/ — Generate AI fix for a finding."""
    try:
        finding = Finding.objects.select_related("scan").get(id=finding_id, scan__user=request.user)
    except Finding.DoesNotExist:
        return Response({"detail": "Finding not found."}, status=404)

    from .services.autofix import generate_fix as do_generate_fix  # noqa: PLC0415
    from .services.autofix import get_api_key_for_provider

    lang = request.data.get("lang") or request.query_params.get("lang", "en")

    # Resolve provider and API key from user profile
    profile = getattr(request.user, "profile", None)
    provider = request.data.get("provider") or (profile.ai_provider if profile else "groq")
    api_key = request.headers.get("X-AI-API-Key", "") or request.headers.get("X-Gemini-API-Key", "")
    if not api_key and profile:
        keys = {
            "groq_api_key": "",  # server-side key, resolved in autofix service
            "gemini_api_key": profile.gemini_api_key or "",
            "openai_api_key": profile.openai_api_key or "",
            "anthropic_api_key": profile.anthropic_api_key or "",
        }
        api_key = get_api_key_for_provider(provider, keys)

    try:
        force = request.data.get("force", False)
        result = do_generate_fix(finding, lang=lang, provider=provider, api_key=api_key, force=force)
    except ValueError as exc:
        return Response({"detail": str(exc)}, status=400)
    except Exception as exc:
        logger.exception("AI fix generation failed for finding %s", finding_id)
        return Response({"detail": f"AI service error: {exc}"}, status=502)

    try:
        from apps.bounty.services import award_fix_points  # noqa: PLC0415
        award_fix_points(request.user, finding)
    except Exception:
        logger.exception("Failed to award bounty points for finding %s", finding_id)

    return Response(result)


@api_view(["POST"])
@perm_classes([IsAuthenticated])
@throttle_classes([AIPocThrottle])
@extend_schema(tags=["AI Fix"], summary="Generate exploit PoC", description="Generate a proof-of-concept exploit for a finding. Rate limited to 10/hour.")
def generate_exploit_poc(request, finding_id):
    """POST /api/scanner/findings/<uuid>/poc/ — Generate exploit PoC for a finding."""
    try:
        finding = Finding.objects.select_related("scan").get(id=finding_id, scan__user=request.user)
    except Finding.DoesNotExist:
        return Response({"detail": "Finding not found."}, status=404)

    from .services.autofix import get_api_key_for_provider  # noqa: PLC0415
    from .services.exploit_poc import generate_poc  # noqa: PLC0415

    lang = request.data.get("lang") or request.query_params.get("lang", "en")

    # Resolve provider and API key from user profile
    profile = getattr(request.user, "profile", None)
    provider = request.data.get("provider") or (profile.ai_provider if profile else "groq")
    api_key = request.headers.get("X-AI-API-Key", "") or request.headers.get("X-Gemini-API-Key", "")
    if not api_key and profile:
        keys = {
            "groq_api_key": "",  # server-side key, resolved in service
            "gemini_api_key": profile.gemini_api_key or "",
            "openai_api_key": profile.openai_api_key or "",
            "anthropic_api_key": profile.anthropic_api_key or "",
        }
        api_key = get_api_key_for_provider(provider, keys)

    try:
        result = generate_poc(finding, lang=lang, provider=provider, api_key=api_key)
    except ValueError as exc:
        return Response({"detail": str(exc)}, status=400)

    return Response(result)


@api_view(["POST"])
@perm_classes([IsAuthenticated])
@throttle_classes([AIFixThrottle])
@extend_schema(tags=["AI Fix"], summary="Apply fix & create PR", description="Apply an AI-generated fix to the repository and create a GitHub pull request.")
def apply_fix(request, finding_id):
    """POST /api/scanner/findings/<uuid>/apply/ — Apply fix, push branch, create PR."""
    try:
        finding = Finding.objects.select_related("scan").get(id=finding_id, scan__user=request.user)
    except Finding.DoesNotExist:
        return Response({"detail": "Finding not found."}, status=404)

    # Récupère le token GitHub de l'utilisateur connecté via OAuth
    github_token = ""
    if request.user and request.user.is_authenticated:
        try:
            github_token = request.user.profile.github_access_token
        except Exception:
            github_token = ""

    from .services.apply_fix import apply_fix_and_create_pr  # noqa: PLC0415

    try:
        result = apply_fix_and_create_pr(finding, github_token=github_token)
    except ValueError as exc:
        return Response({"detail": str(exc)}, status=400)

    return Response(result)


@api_view(["POST"])
@perm_classes([IsAuthenticated])
@throttle_classes([AIFixThrottle])
@extend_schema(tags=["AI Fix"], summary="Fix all & create mega PR", description="Generate AI fixes for all open findings in a scan and create a single pull request.")
def fix_all_create_pr(request, scan_id):
    """POST /api/scanner/scans/<uuid>/fix-all-pr/ — Generate fixes for all open findings and create a single mega PR."""
    try:
        scan = Scan.objects.get(id=scan_id, user=request.user)
    except Scan.DoesNotExist:
        return Response({"detail": "Scan not found."}, status=404)

    if scan.status != "completed":
        return Response({"detail": "Scan is not completed yet."}, status=400)

    # Get open findings (exclude false_positive, accepted_risk, fixed)
    open_findings = Finding.objects.filter(
        scan=scan,
    ).exclude(
        status__in=["false_positive", "accepted_risk", "fixed"],
    ).order_by("-severity", "file_path")

    if not open_findings.exists():
        return Response({"detail": "No fixable findings."}, status=400)

    # Get GitHub token
    github_token = ""
    if request.user and request.user.is_authenticated:
        try:
            github_token = request.user.profile.github_access_token
        except Exception:
            github_token = ""

    if not github_token:
        return Response({"detail": "GitHub token required. Connect via GitHub OAuth."}, status=400)

    lang = request.data.get("lang") or request.query_params.get("lang", "en")

    from .services.mega_fix import fix_all_and_create_pr  # noqa: PLC0415

    try:
        result = fix_all_and_create_pr(
            scan=scan,
            findings=open_findings,
            github_token=github_token,
            user=request.user,
            lang=lang,
        )
    except ValueError as exc:
        return Response({"detail": str(exc)}, status=400)

    return Response(result)


@api_view(["GET"])
@perm_classes([IsAuthenticated])
@extend_schema(tags=["Scans"], summary="Get source file content", parameters=[OpenApiParameter(name="path", type=str, required=True, description="Relative file path within the scan workspace")])
def source_file(request, scan_id):
    """GET /api/scanner/scans/<uuid>/source/?path=<filepath> — Read full source file."""
    import os

    try:
        scan = Scan.objects.get(id=scan_id, user=request.user)
    except Scan.DoesNotExist:
        return Response({"detail": "Scan not found."}, status=404)

    file_path = request.query_params.get("path", "")
    if not file_path:
        return Response({"detail": "Missing 'path' parameter."}, status=400)

    workspace = scan.workspace_path
    if not workspace:
        return Response({"detail": "Workspace not available."}, status=404)

    full_path = os.path.join(workspace, file_path)
    # Prevent path traversal
    if not os.path.realpath(full_path).startswith(os.path.realpath(workspace)):
        return Response({"detail": "Invalid file path."}, status=400)

    if not os.path.isfile(full_path):
        return Response({"detail": "File not found."}, status=404)

    try:
        with open(full_path, encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError:
        return Response({"detail": "Could not read file."}, status=500)

    return Response({"content": content, "path": file_path})


@api_view(["GET"])
@perm_classes([IsAuthenticated])
@throttle_classes([ReportThrottle])
@extend_schema(tags=["Reports"], summary="Download PDF report", description="Generate and download a PDF security report. Rate limited to 20/hour.")
def download_report(request, scan_id):
    """GET /api/scanner/scans/<uuid>/report/pdf/ — Generate and download PDF report."""
    try:
        scan = Scan.objects.get(id=scan_id, user=request.user)
    except Scan.DoesNotExist:
        return Response({"detail": "Scan not found."}, status=404)

    if scan.status != "completed":
        return Response({"detail": "Scan is not completed yet."}, status=400)

    from .services.pdf_report import generate_report_pdf  # noqa: PLC0415

    pdf_bytes = generate_report_pdf(scan)

    # Derive filename
    if scan.source_url:
        name = scan.source_url.rstrip("/").rstrip(".git").split("/")[-1]
    else:
        name = "scan"
    filename = f"SecureScan-{name}-{scan.created_at.strftime('%Y%m%d')}.pdf"

    response = HttpResponse(pdf_bytes, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@api_view(["GET"])
@perm_classes([IsAuthenticated])
@throttle_classes([ReportThrottle])
@extend_schema(tags=["Reports"], summary="Download HTML report")
def download_report_html(request, scan_id):
    """GET /api/scanner/scans/<uuid>/report/html/ — Download HTML report."""
    try:
        scan = Scan.objects.get(id=scan_id, user=request.user)
    except Scan.DoesNotExist:
        return Response({"detail": "Scan not found."}, status=404)

    if scan.status != "completed":
        return Response({"detail": "Scan is not completed yet."}, status=400)

    from .services.pdf_report import build_report_context, render_report_html  # noqa: PLC0415

    ctx = build_report_context(scan)
    html_string = render_report_html(scan)

    filename = f"SecureScan-{ctx['project_name']}-{scan.created_at.strftime('%Y%m%d')}.html"
    return render(request, 'report.html', {'html_string': html_string})
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@api_view(["GET"])
@perm_classes([IsAuthenticated])
@throttle_classes([ReportThrottle])
@extend_schema(tags=["Reports"], summary="Download professional report")
def download_pentest_report(request, scan_id):
    """GET /api/scanner/scans/<uuid>/report/pentest/ — Download professional pentest PDF report."""
    try:
        scan = Scan.objects.get(id=scan_id, user=request.user)
    except Scan.DoesNotExist:
        return Response({"detail": "Scan not found."}, status=404)

    if scan.status != "completed":
        return Response({"detail": "Scan is not completed yet."}, status=400)

    from .services.pdf_report import generate_pentest_report_pdf  # noqa: PLC0415

    pdf_bytes = generate_pentest_report_pdf(scan)

    # Derive filename
    if scan.source_url:
        name = scan.source_url.rstrip("/").split("/")[-1].replace(":", "_")
    else:
        name = "pentest"
    filename = f"SecureScan-Pentest-{name}-{scan.created_at.strftime('%Y%m%d')}.pdf"

    response = HttpResponse(pdf_bytes, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@api_view(["PATCH"])
@perm_classes([IsAuthenticated])
@extend_schema(tags=["Findings"], summary="Update finding status", description="Update the status of a finding (open, false_positive, accepted_risk, fixed).")
def update_finding_status(request, finding_id):
    """PATCH /api/scanner/findings/<uuid>/status/ — Update finding status."""
    try:
        finding = Finding.objects.select_related("scan").get(id=finding_id, scan__user=request.user)
    except Finding.DoesNotExist:
        return Response({"detail": "Finding not found."}, status=404)

    serializer = FindingUpdateSerializer(finding, data=request.data, partial=True)
    serializer.is_valid(raise_exception=True)
    serializer.save()
    return Response(FindingSerializer(finding).data)


@api_view(["POST"])
@perm_classes([IsAuthenticated])
@throttle_classes([AIChatThrottle])
@extend_schema(tags=["AI Fix"], summary="AI chat message", description="Send a message to the AI security assistant. Rate limited to 30/hour.")
def chat_message(request):
    """POST /api/scanner/chat/ — Send a message to the security chatbot."""
    from .services.autofix import get_api_key_for_provider  # noqa: PLC0415
    from .services.chat import chat  # noqa: PLC0415

    message = request.data.get("message", "").strip()
    if not message:
        return Response({"detail": "Message is required."}, status=400)

    history = request.data.get("history", [])
    finding_id = request.data.get("finding_id")
    lang = request.data.get("lang", "en")

    # Resolve provider and API key
    profile = getattr(request.user, "profile", None)
    provider = request.data.get("provider") or (profile.ai_provider if profile else "groq")
    api_key = ""
    if profile:
        keys = {
            "groq_api_key": "",
            "gemini_api_key": profile.gemini_api_key or "",
            "openai_api_key": profile.openai_api_key or "",
            "anthropic_api_key": profile.anthropic_api_key or "",
        }
        api_key = get_api_key_for_provider(provider, keys)

    # Load finding context if provided
    finding = None
    if finding_id:
        try:
            finding = Finding.objects.select_related("scan").get(id=finding_id, scan__user=request.user)
        except Finding.DoesNotExist:
            pass

    # Build user scan context — the chatbot needs to know about the user's projects
    user_scans = (
        Scan.objects.filter(user=request.user)
        .order_by("-created_at")[:20]
        .values(
            "id", "source_type", "source_url", "status", "total_findings",
            "critical_count", "high_count", "medium_count", "low_count",
            "security_score", "cvss_max_score", "detected_languages",
            "workspace_path", "created_at",
        )
    )
    scan_context = list(user_scans)

    # Add top findings summary per scan for the most recent completed scans
    scan_findings_summary = {}
    completed_scan_ids = [s["id"] for s in scan_context if s["status"] == "completed"][:5]
    if completed_scan_ids:
        top_findings = (
            Finding.objects.filter(scan_id__in=completed_scan_ids)
            .exclude(status="false_positive")
            .order_by("scan_id", "-severity")
            .values("scan_id", "title", "severity", "tool", "owasp_category", "file_path")
        )
        for f in top_findings:
            sid = str(f["scan_id"])
            if sid not in scan_findings_summary:
                scan_findings_summary[sid] = []
            if len(scan_findings_summary[sid]) < 10:
                scan_findings_summary[sid].append(f)

    try:
        reply = chat(
            message=message,
            history=history,
            provider=provider,
            api_key=api_key,
            finding=finding,
            lang=lang,
            user_scans=scan_context,
            scan_findings=scan_findings_summary,
        )
    except ValueError as exc:
        return Response({"detail": str(exc)}, status=400)

    return Response({"reply": reply})


@api_view(["GET"])
@perm_classes([IsAuthenticated])
@extend_schema(tags=["Scans"], summary="Compare two scans", parameters=[OpenApiParameter(name="scan1", type=str, required=True), OpenApiParameter(name="scan2", type=str, required=True)])
def compare_scans(request):
    """GET /api/scanner/scans/compare/?scan1=<uuid>&scan2=<uuid> — Compare two scans."""
    scan1_id = request.query_params.get("scan1")
    scan2_id = request.query_params.get("scan2")

    if not scan1_id or not scan2_id:
        return Response({"detail": "Both scan1 and scan2 parameters are required."}, status=400)

    try:
        scan1 = Scan.objects.get(id=scan1_id, user=request.user, status="completed")
        scan2 = Scan.objects.get(id=scan2_id, user=request.user, status="completed")
    except Scan.DoesNotExist:
        return Response({"detail": "One or both scans not found or not completed."}, status=404)

    findings1 = {(f.rule_id, f.file_path): f for f in scan1.findings.exclude(status="false_positive")}
    findings2 = {(f.rule_id, f.file_path): f for f in scan2.findings.exclude(status="false_positive")}

    keys1 = set(findings1.keys())
    keys2 = set(findings2.keys())

    new_keys = keys2 - keys1
    fixed_keys = keys1 - keys2
    unchanged_keys = keys1 & keys2

    def serialize_finding(f):
        return {
            "id": str(f.id), "rule_id": f.rule_id, "file_path": f.file_path,
            "severity": f.severity, "title": f.title, "owasp_category": f.owasp_category,
            "tool": f.tool, "line_start": f.line_start, "status": f.status,
        }

    return Response({
        "scan1": ScanStatusSerializer(scan1).data,
        "scan2": ScanStatusSerializer(scan2).data,
        "delta": {
            "score_change": (scan2.security_score or 0) - (scan1.security_score or 0),
            "findings_change": scan2.total_findings - scan1.total_findings,
            "new_count": len(new_keys),
            "fixed_count": len(fixed_keys),
            "unchanged_count": len(unchanged_keys),
        },
        "new_findings": [serialize_finding(findings2[k]) for k in sorted(new_keys)],
        "fixed_findings": [serialize_finding(findings1[k]) for k in sorted(fixed_keys)],
        "unchanged_findings": [serialize_finding(findings2[k]) for k in sorted(unchanged_keys)],
    })


# ===============================
# Public Badge SVG
# ===============================

def _score_color(score: float) -> str:
    """Return a hex color for the security score."""
    if score >= 80:
        return "#22c55e"  # green
    if score >= 60:
        return "#eab308"  # yellow
    if score >= 40:
        return "#f97316"  # orange
    return "#ef4444"  # red


_BADGE_SVG = """\
<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" role="img" aria-label="SecureScan: {score_text}">
  <title>SecureScan: {score_text}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="{width}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="{label_width}" height="20" fill="#555"/>
    <rect x="{label_width}" width="{value_width}" height="20" fill="{color}"/>
    <rect width="{width}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text aria-hidden="true" x="{label_center}" y="15" fill="#010101" fill-opacity=".3">{label}</text>
    <text x="{label_center}" y="14">{label}</text>
    <text aria-hidden="true" x="{value_center}" y="15" fill="#010101" fill-opacity=".3">{score_text}</text>
    <text x="{value_center}" y="14">{score_text}</text>
  </g>
</svg>"""

_BADGE_UNKNOWN = """\
<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" role="img" aria-label="SecureScan: unknown">
  <title>SecureScan: unknown</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="{width}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="{label_width}" height="20" fill="#555"/>
    <rect x="{label_width}" width="{value_width}" height="20" fill="#9ca3af"/>
    <rect width="{width}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text aria-hidden="true" x="{label_center}" y="15" fill="#010101" fill-opacity=".3">{label}</text>
    <text x="{label_center}" y="14">{label}</text>
    <text aria-hidden="true" x="{value_center}" y="15" fill="#010101" fill-opacity=".3">unknown</text>
    <text x="{value_center}" y="14">unknown</text>
  </g>
</svg>"""


def _build_badge(score: float | None, label: str = "SecureScan") -> str:
    """Generate a shields.io-style SVG badge."""
    label_width = int(len(label) * 6.5 + 12)

    if score is None:
        value_text = "unknown"
        value_width = int(len(value_text) * 6.5 + 12)
        width = label_width + value_width
        return _BADGE_UNKNOWN.format(
            width=width,
            label_width=label_width,
            value_width=value_width,
            label_center=label_width / 2,
            value_center=label_width + value_width / 2,
            label=label,
        )

    score_text = f"{score:.0f}/100"
    color = _score_color(score)
    value_width = int(len(score_text) * 6.5 + 12)
    width = label_width + value_width

    return _BADGE_SVG.format(
        width=width,
        label_width=label_width,
        value_width=value_width,
        label_center=label_width / 2,
        value_center=label_width + value_width / 2,
        label=label,
        score_text=score_text,
        color=color,
    )


@require_GET
def badge_svg(request, owner, repo):
    """GET /api/scanner/badge/<owner>/<repo>.svg — Public SVG badge for a repo."""
    # Find the latest completed scan matching this GitHub repo
    scan = (
        Scan.objects.filter(
            status="completed",
            source_url__icontains=f"github.com/{owner}/{repo}",
        )
        .order_by("-completed_at")
        .values_list("security_score", flat=True)
        .first()
    )

    svg = _build_badge(scan)
    response = HttpResponse(svg, content_type="image/svg+xml")
    response["Cache-Control"] = "public, max-age=300, s-maxage=300"
    response["Access-Control-Allow-Origin"] = "*"
    return response


def _github_create_file_pr(github_token, owner, repo, branch_name, file_path,
                           file_content, commit_msg, pr_title, pr_body,
                           existing_file=False, prepend_to_existing=False):
    """Helper: create a branch, add/update a file, and open a PR.

    Returns dict {"pr_url": ...} on success.
    Raises ValueError on user-facing errors, httpx.HTTPStatusError on API errors.
    """
    import base64
    import httpx

    headers = {
        "Authorization": f"Bearer {github_token}",
        "Accept": "application/vnd.github+json",
    }

    # Validate token first
    user_resp = httpx.get("https://api.github.com/user", headers=headers, timeout=10)
    if user_resp.status_code == 401:
        raise ValueError("GitHub token expired or revoked. Please reconnect your GitHub account.")

    # Get authenticated user login
    gh_user = user_resp.json().get("login", "")

    # Get default branch
    repo_resp = httpx.get(
        f"https://api.github.com/repos/{owner}/{repo}",
        headers=headers, timeout=10,
    )
    if repo_resp.status_code == 404:
        raise ValueError(f"Repository {owner}/{repo} not found. Make sure your GitHub account has access to this repo.")
    repo_resp.raise_for_status()
    repo_data = repo_resp.json()
    default_branch = repo_data.get("default_branch", "main")
    can_push = repo_data.get("permissions", {}).get("push", False)

    # If user can't push, fork the repo first
    fork_owner = owner
    if not can_push:
        logger.info("User %s cannot push to %s/%s, forking...", gh_user, owner, repo)
        fork_resp = httpx.post(
            f"https://api.github.com/repos/{owner}/{repo}/forks",
            headers=headers, timeout=30,
            json={"default_branch_only": True},
        )
        if fork_resp.status_code not in (200, 202):
            raise ValueError(f"Cannot fork {owner}/{repo}. Check your GitHub permissions.")
        fork_owner = gh_user
        # Wait for fork to be ready
        import time
        for _ in range(10):
            check = httpx.get(
                f"https://api.github.com/repos/{fork_owner}/{repo}",
                headers=headers, timeout=10,
            )
            if check.status_code == 200:
                break
            time.sleep(1)

    # Get base SHA from the target repo (fork or original)
    ref_resp = httpx.get(
        f"https://api.github.com/repos/{fork_owner}/{repo}/git/ref/heads/{default_branch}",
        headers=headers, timeout=10,
    )
    ref_resp.raise_for_status()
    base_sha = ref_resp.json()["object"]["sha"]

    # If prepending to existing file, fetch from original repo
    file_sha = None
    if prepend_to_existing or existing_file:
        existing_resp = httpx.get(
            f"https://api.github.com/repos/{owner}/{repo}/contents/{file_path}?ref={default_branch}",
            headers=headers, timeout=10,
        )
        if existing_resp.status_code == 200:
            existing_data = existing_resp.json()
            file_sha = existing_data["sha"]
            if prepend_to_existing:
                old_content = base64.b64decode(existing_data["content"]).decode("utf-8")
                file_content = file_content + old_content

    # Create or reset branch on fork_owner's repo
    create_ref = httpx.post(
        f"https://api.github.com/repos/{fork_owner}/{repo}/git/refs",
        headers=headers, timeout=10,
        json={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
    )
    if create_ref.status_code == 422:
        httpx.patch(
            f"https://api.github.com/repos/{fork_owner}/{repo}/git/refs/heads/{branch_name}",
            headers=headers, timeout=10,
            json={"sha": base_sha, "force": True},
        )
    elif create_ref.status_code not in (200, 201):
        logger.error("Create ref failed %s: %s", create_ref.status_code, create_ref.text[:500])
        raise ValueError("Failed to create branch. Check your GitHub permissions.")

    # Create/update file on branch (on fork_owner's repo)
    put_json = {
        "message": commit_msg,
        "content": base64.b64encode(file_content.encode("utf-8")).decode("ascii"),
        "branch": branch_name,
    }
    # For forks, get the file SHA from the fork's default branch if it exists
    if fork_owner != owner:
        fork_file_resp = httpx.get(
            f"https://api.github.com/repos/{fork_owner}/{repo}/contents/{file_path}?ref={default_branch}",
            headers=headers, timeout=10,
        )
        if fork_file_resp.status_code == 200:
            put_json["sha"] = fork_file_resp.json()["sha"]
    elif file_sha:
        put_json["sha"] = file_sha

    update_resp = httpx.put(
        f"https://api.github.com/repos/{fork_owner}/{repo}/contents/{file_path}",
        headers=headers, timeout=10,
        json=put_json,
    )
    if update_resp.status_code in (404, 403):
        logger.error("Update file failed %s: %s", update_resp.status_code, update_resp.text[:500])
        raise ValueError(f"Cannot write to {fork_owner}/{repo}. Check your GitHub permissions.")
    update_resp.raise_for_status()

    # Create PR — always target the original repo
    pr_head = branch_name if fork_owner == owner else f"{fork_owner}:{branch_name}"
    pr_resp = httpx.post(
        f"https://api.github.com/repos/{owner}/{repo}/pulls",
        headers=headers, timeout=15,
        json={
            "title": pr_title,
            "body": pr_body,
            "head": pr_head,
            "base": default_branch,
        },
    )
    if pr_resp.status_code == 422:
        # PR already exists
        search_head = f"{fork_owner}:{branch_name}" if fork_owner != owner else f"{owner}:{branch_name}"
        existing = httpx.get(
            f"https://api.github.com/repos/{owner}/{repo}/pulls?head={search_head}&state=open",
            headers=headers, timeout=10,
        )
        pulls = existing.json() if existing.status_code == 200 else []
        if pulls:
            return {"pr_url": pulls[0]["html_url"]}
        raise ValueError("Could not create PR.")

    pr_resp.raise_for_status()
    return {"pr_url": pr_resp.json()["html_url"]}


def _get_github_token(user):
    try:
        token = user.profile.github_access_token
        if token:
            return token
    except Exception:
        pass
    return ""


@api_view(["POST"])
@perm_classes([IsAuthenticated])
def badge_create_pr(request, owner, repo):
    """POST /api/scanner/badge/<owner>/<repo>/pr/ — Create a PR adding the badge to README."""
    import httpx

    github_token = _get_github_token(request.user)
    if not github_token:
        return Response({"error": "GitHub token required. Connect via GitHub OAuth."}, status=400)

    badge_origin = request.build_absolute_uri("/")
    badge_url = f"{badge_origin}api/scanner/badge/{owner}/{repo}.svg"
    repo_url = f"https://github.com/{owner}/{repo}"
    badge_md = f"[![SecureScan]({badge_url})]({repo_url})\n\n"

    try:
        result = _github_create_file_pr(
            github_token, owner, repo,
            branch_name="securescan/add-badge",
            file_path="README.md",
            file_content=badge_md,
            commit_msg="docs: add SecureScan security badge",
            pr_title="docs: add SecureScan security badge",
            pr_body=(
                "## SecureScan Badge\n\n"
                "Adds a live security score badge to the README.\n"
                "The badge updates automatically after each scan.\n\n"
                f"![badge preview]({badge_url})\n\n"
                "---\n*Generated by SecureScan*"
            ),
            prepend_to_existing=True,
        )
        return Response(result)
    except ValueError as exc:
        return Response({"error": str(exc)}, status=400)
    except httpx.HTTPStatusError as exc:
        logger.error("Badge PR GitHub error %s: %s", exc.response.status_code, exc.response.text[:500])
        return Response({"error": f"GitHub API error: {exc.response.status_code}"}, status=502)


# ---------------------------------------------------------------------------
# GitHub App Webhook
# ---------------------------------------------------------------------------

logger.error("Badge PR GitHub error %s: %s", exc.response.status_code, exc.response.text[:500])
        return Response({"error": f"GitHub API error: {exc.response.status_code}"}, status=502)


# ---------------------------------------------------------------------------
# GitHub App Webhook
# ---------------------------------------------------------------------------

@require_POST
def github_app_webhook(request):
    """POST /api/scanner/github/webhook/ — Receive GitHub App webhook events."""
    from .services.github_app import verify_webhook_signature  # noqa: PLC0415

    # Verify signature
    signature = request.headers.get("X-Hub-Signature-256", "")
    if signature and not verify_webhook_signature(request.body, signature):
        logger.warning("GitHub webhook signature mismatch. Header: %s", signature[:30])
        return JsonResponse({"error": "Invalid signature"}, status=403)
    if not signature:
        logger.warning("GitHub webhook received without signature header")

    event = request.headers.get("X-GitHub-Event", "")
    try:
        payload = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON"}, status=400)

    if event == "pull_request":
        return _handle_pr_event(payload)
    elif event == "check_suite":
        return _handle_check_suite_event(payload)
    elif event == "installation":
        return _handle_installation_event(payload)
    elif event == "push":
        return _handle_push_event(payload)

    return JsonResponse({"status": "ignored", "event": event})


def _handle_pr_event(payload):
    """Handle pull_request webhook: opened, synchronize, reopened."""
    action = payload.get("action")
    if action not in ("opened", "synchronize", "reopened"):
        return JsonResponse({"status": "ignored", "action": action})

    pr = payload.get("pull_request", {})
    repo = payload.get("repository", {})
    installation = payload.get("installation", {})

    installation_id = installation.get("id")
    if not installation_id:
        return JsonResponse({"error": "No installation ID"}, status=400)

    # Find the user linked to this installation
    from apps.accounts.models import GitHubAppInstallation  # noqa: PLC0415

    try:
        app_install = GitHubAppInstallation.objects.get(installation_id=installation_id, is_active=True)
    except GitHubAppInstallation.DoesNotExist:
        # Installation not linked yet — still create the scan without a user
        app_install = None

    # Avoid duplicate scans for the same PR + SHA
    existing = Scan.objects.filter(
        github_installation_id=installation_id,
        github_pr_number=pr.get("number"),
        github_head_sha=pr.get("head", {}).get("sha", ""),
    ).exists()
    if existing:
        return JsonResponse({"status": "duplicate"})

    # Create scan
    scan = Scan.objects.create(
        user=app_install.user if app_install else None,
        source_type="github_app",
        source_url=repo.get("clone_url", ""),
        status="pending",
        github_installation_id=installation_id,
        github_pr_number=pr.get("number"),
        github_repo_full_name=repo.get("full_name", ""),
        github_head_sha=pr.get("head", {}).get("sha", ""),
    )

    # Dispatch scan task
    from .tasks.github_app_orchestrator import orchestrate_github_app_scan  # noqa: PLC0415

    result = orchestrate_github_app_scan.delay(str(scan.id))
    scan.celery_task_id = result.id
    scan.save(update_fields=["celery_task_id"])

    return JsonResponse({"status": "scan_created", "scan_id": str(scan.id)}, status=202)


def _handle_check_suite_event(payload):
    """Handle check_suite webhook: triggered automatically when a PR is opened on repos with Checks permission."""
    action = payload.get("action")
    if action != "requested":
        return JsonResponse({"status": "ignored", "action": action})

    check_suite = payload.get("check_suite", {})
    pull_requests = check_suite.get("pull_requests", [])
    if not pull_requests:
        return JsonResponse({"status": "ignored", "reason": "no PR in check_suite"})

    pr = pull_requests[0]
    repo = payload.get("repository", {})
    installation = payload.get("installation", {})
    installation_id = installation.get("id")
    if not installation_id:
        return JsonResponse({"error": "No installation ID"}, status=400)

    head_sha = check_suite.get("head_sha", "")
    pr_number = pr.get("number")

    from apps.accounts.models import GitHubAppInstallation  # noqa: PLC0415

    try:
        app_install = GitHubAppInstallation.objects.get(installation_id=installation_id, is_active=True)
    except GitHubAppInstallation.DoesNotExist:
        app_install = None

    # Avoid duplicates
    existing = Scan.objects.filter(
        github_installation_id=installation_id,
        github_pr_number=pr_number,
        github_head_sha=head_sha,
    ).exists()
    if existing:
        return JsonResponse({"status": "duplicate"})

    scan = Scan.objects.create(
        user=app_install.user if app_install else None,
        source_type="github_app",
        source_url=repo.get("clone_url", ""),
        status="pending",
        github_installation_id=installation_id,
        github_pr_number=pr_number,
        github_repo_full_name=repo.get("full_name", ""),
        github_head_sha=head_sha,
    )

    from .tasks.github_app_orchestrator import orchestrate_github_app_scan  # noqa: PLC0415

    result = orchestrate_github_app_scan.delay(str(scan.id))
    scan.celery_task_id = result.id
    scan.save(update_fields=["celery_task_id"])

    return JsonResponse({"status": "scan_created", "scan_id": str(scan.id)}, status=202)


def _handle_installation_event(payload):
    """Handle installation webhook: created, deleted, suspend, unsuspend."""
    from apps.accounts.models import GitHubAppInstallation  # noqa: PLC0415

    action = payload.get("action")
    installation = payload.get("installation", {})
    installation_id = installation.get("id")
    account = installation.get("account", {})

    if action == "created":
        GitHubAppInstallation.objects.update_or_create(
            installation_id=installation_id,
            defaults={
                "account_login": account.get("login", ""),
                "account_type": account.get("type", "User"),
                "is_active": True,
            },
        )
    elif action == "deleted":
        GitHubAppInstallation.objects.filter(installation_id=installation_id).update(is_active=False)
    elif action == "suspend":
        from django.utils import timezone as tz  # noqa: PLC0415
        GitHubAppInstallation.objects.filter(installation_id=installation_id).update(
            is_active=False, suspended_at=tz.now(),
        )
    elif action == "unsuspend":
        GitHubAppInstallation.objects.filter(installation_id=installation_id).update(
            is_active=True, suspended_at=None,
        )

    return JsonResponse({"status": "ok", "action": action})


def _handle_push_event(payload):
    """Handle push webhook: auto-scan on push to monitored repo's default branch."""
    from django.utils import timezone as tz  # noqa: PLC0415

    from apps.accounts.models import GitHubAppInstallation  # noqa: PLC0415
    from apps.monitoring.models import MonitoredRepo  # noqa: PLC0415

    ref = payload.get("ref", "")  # e.g. "refs/heads/main"
    repo = payload.get("repository", {})
    installation = payload.get("installation", {})
    installation_id = installation.get("id")
    head_commit = payload.get("head_commit", {})
    head_sha = head_commit.get("id", "") if head_commit else ""
    repo_full_name = repo.get("full_name", "")

    if not repo_full_name:
        return JsonResponse({"status": "ignored", "reason": "missing data"})

    # Extract branch name from ref
    branch = ref.replace("refs/heads/", "") if ref.startswith("refs/heads/") else ""
    if not branch:
        return JsonResponse({"status": "ignored", "reason": "not a branch push"})

    # Find monitored repos matching this repo + branch
    monitored_repos = MonitoredRepo.objects.filter(
        repo_full_name=repo_full_name,
        default_branch=branch,
        is_active=True,
    )
    if not monitored_repos.exists():
        return JsonResponse({"status": "ignored", "reason": "repo not monitored"})

    # Cooldown: skip if last scan was too recent
    for monitored in monitored_repos:
        if monitored.last_scan and monitored.last_scan.created_at:
            elapsed = (tz.now() - monitored.last_scan.created_at).total_seconds()
            if elapsed < monitored.scan_cooldown_minutes * 60:
                return JsonResponse({"status": "ignored", "reason": "cooldown"})

    # Avoid duplicate scans for the same SHA
    existing = Scan.objects.filter(
        github_repo_full_name=repo_full_name,
        github_head_sha=head_sha,
    ).exists()
    if existing:
        return JsonResponse({"status": "duplicate"})

    # Find user linked to this installation
    try:
        app_install = GitHubAppInstallation.objects.get(installation_id=installation_id, is_active=True)
    except GitHubAppInstallation.DoesNotExist:
        app_install = None

    # Create scan
    scan = Scan.objects.create(
        user=app_install.user if app_install else monitored_repos.first().user,
        source_type="git" if not installation_id else "github_app",
        source_url=repo.get("clone_url", ""),
        status="pending",
        github_installation_id=installation_id or 0,
        github_repo_full_name=repo_full_name,
        github_head_sha=head_sha,
    )

    # Dispatch scan — use standard orchestrator for repos without GitHub App installation
    if installation_id:
        from .tasks.github_app_orchestrator import orchestrate_github_app_scan  # noqa: PLC0415
        result = orchestrate_github_app_scan.delay(str(scan.id))
    else:
        from .tasks.orchestrator import orchestrate_scan  # noqa: PLC0415
        result = orchestrate_scan.delay(str(scan.id))
    scan.celery_task_id = result.id
    scan.save(update_fields=["celery_task_id"])

    return JsonResponse({"status": "scan_created", "scan_id": str(scan.id)}, status=202)


