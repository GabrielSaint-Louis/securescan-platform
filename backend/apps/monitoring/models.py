import uuid

from django.conf import settings
from django.db import models


class MonitoredRepo(models.Model):
    """Repository with continuous monitoring enabled — auto-scan on push to default branch."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="monitored_repos",
    )
    github_installation_id = models.IntegerField(db_index=True)
    repo_full_name = models.CharField(max_length=255, db_index=True)
    default_branch = models.CharField(max_length=100, default="main")
    is_active = models.BooleanField(default=True)
    last_scan = models.ForeignKey(
        "scanner.Scan",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )
    last_security_score = models.FloatField(null=True, blank=True)
    scan_cooldown_minutes = models.IntegerField(default=5)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = [("user", "repo_full_name")]
        ordering = ["-updated_at"]

    def __str__(self):
        return f"Monitor({self.repo_full_name})"


class NotificationChannel(models.Model):
    """User-configured notification destination (Slack, Discord, Email)."""

    CHANNEL_TYPE_CHOICES = [
        ("slack", "Slack Webhook"),
        ("discord", "Discord Webhook"),
        ("email", "Email (SMTP)"),
    ]

    EVENT_CHOICES = [
        ("scan.completed", "Scan Completed"),
        ("scan.failed", "Scan Failed"),
        ("score.decreased", "Security Score Decreased"),
        ("finding.new_critical", "New Critical Vulnerability"),
        ("finding.new_high", "New High Vulnerability"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="notification_channels",
    )
    channel_type = models.CharField(max_length=10, choices=CHANNEL_TYPE_CHOICES)
    name = models.CharField(max_length=100)
    config = models.JSONField(default=dict)  # {"webhook_url": "..."} or {"email": "..."}
    events = models.JSONField(default=list)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"Channel({self.channel_type}: {self.name})"


class ScanComparison(models.Model):
    """Stores the diff between two consecutive scans for a monitored repo."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    monitored_repo = models.ForeignKey(
        MonitoredRepo,
        on_delete=models.CASCADE,
        related_name="comparisons",
    )
    previous_scan = models.ForeignKey(
        "scanner.Scan",
        null=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )
    current_scan = models.ForeignKey(
        "scanner.Scan",
        on_delete=models.CASCADE,
        related_name="+",
    )
    score_delta = models.FloatField(default=0.0)
    new_findings_count = models.IntegerField(default=0)
    fixed_findings_count = models.IntegerField(default=0)
    new_critical_count = models.IntegerField(default=0)
    new_high_count = models.IntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"Comparison({self.monitored_repo.repo_full_name} — delta {self.score_delta:+.1f})"


class InAppNotification(models.Model):
    """In-app notification displayed in the bell dropdown."""

    NOTIF_TYPE_CHOICES = [
        ("scan_completed", "Scan Completed"),
        ("scan_failed", "Scan Failed"),
        ("new_critical", "New Critical Vulnerability"),
        ("new_high", "New High Vulnerability"),
        ("score_decreased", "Security Score Decreased"),
        ("fix_applied", "Fix Applied"),
        ("bounty_level_up", "Bounty Level Up"),
    ]

    NOTIF_ICONS = {
        "scan_completed": "check_circle",
        "scan_failed": "error",
        "new_critical": "gpp_bad",
        "new_high": "warning",
        "score_decreased": "trending_down",
        "fix_applied": "build",
        "bounty_level_up": "military_tech",
    }

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="in_app_notifications",
    )
    notif_type = models.CharField(max_length=20, choices=NOTIF_TYPE_CHOICES)
    title = models.CharField(max_length=200)
    message = models.TextField(blank=True, default="")
    link = models.CharField(max_length=500, blank=True, default="")
    is_read = models.BooleanField(default=False, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "is_read", "-created_at"]),
        ]

    @property
    def icon(self):
        return self.NOTIF_ICONS.get(self.notif_type, "notifications")

    def __str__(self):
        return f"Notif({self.notif_type}: {self.title[:40]})"
