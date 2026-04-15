"""Celery tasks for continuous monitoring notifications."""

import logging

from celery import shared_task

logger = logging.getLogger(__name__)


@shared_task(bind=True, max_retries=3, default_retry_delay=30)
def process_monitoring_scan_completed(self, scan_id: str):
    """Check if a completed scan belongs to a monitored repo, compare, and notify."""
    from apps.scanner.models import Scan  # noqa: PLC0415

    from .models import MonitoredRepo, ScanComparison  # noqa: PLC0415
    from .services.scan_diff import compare_scans  # noqa: PLC0415

    try:
        scan = Scan.objects.get(id=scan_id)
    except Scan.DoesNotExist:
        logger.warning("Scan %s not found for monitoring", scan_id)
        return

    if not scan.github_repo_full_name:
        return

    # Find monitored repo for this scan
    repos = MonitoredRepo.objects.filter(
        repo_full_name=scan.github_repo_full_name,
        is_active=True,
    )
    if not repos.exists():
        return

    for repo in repos:
        previous_scan = repo.last_scan
        diff = compare_scans(previous_scan, scan)

        # Save comparison
        ScanComparison.objects.create(
            monitored_repo=repo,
            previous_scan=previous_scan,
            current_scan=scan,
            score_delta=diff["score_delta"],
            new_findings_count=diff["new_findings_count"],
            fixed_findings_count=diff["fixed_findings_count"],
            new_critical_count=diff["new_critical_count"],
            new_high_count=diff["new_high_count"],
        )

        # Update monitored repo
        repo.last_scan = scan
        repo.last_security_score = diff["current_score"]
        repo.save(update_fields=["last_scan", "last_security_score", "updated_at"])

        # Determine which events were triggered
        events = ["scan.completed"]
        if diff["score_delta"] < 0:
            events.append("score.decreased")
        if diff["new_critical_count"] > 0:
            events.append("finding.new_critical")
        if diff["new_high_count"] > 0:
            events.append("finding.new_high")

        # Build notification payload
        notification_data = {
            "repo_full_name": repo.repo_full_name,
            "scan_id": scan_id,
            "scan_url": "",
            **diff,
        }

        # Create in-app notifications
        from .services.in_app import (  # noqa: PLC0415
            notify_new_critical,
            notify_new_high,
            notify_scan_completed,
            notify_score_decreased,
        )

        notify_scan_completed(repo.user, scan)
        if diff["new_critical_count"] > 0:
            notify_new_critical(repo.user, scan, diff["new_critical_count"])
        if diff["new_high_count"] > 0:
            notify_new_high(repo.user, scan, diff["new_high_count"])
        if diff["score_delta"] < 0:
            notify_score_decreased(repo.user, scan, diff["score_delta"])

        # Dispatch to all matching channels for this user
        for event in events:
            dispatch_notifications.delay(repo.user_id, event, notification_data)


@shared_task(bind=True, max_retries=3, default_retry_delay=15)
def dispatch_notifications(self, user_id: int, event: str, data: dict):
    """Send notification to all channels subscribed to this event for the user."""
    from .models import NotificationChannel  # noqa: PLC0415
    from .services.notifications import (  # noqa: PLC0415
        send_discord_notification,
        send_email_notification,
        send_slack_notification,
    )

    channels = NotificationChannel.objects.filter(
        user_id=user_id,
        is_active=True,
        events__contains=[event],
    )

    for channel in channels:
        try:
            if channel.channel_type == "slack":
                webhook_url = channel.config.get("webhook_url", "")
                if webhook_url:
                    send_slack_notification(webhook_url, data)
            elif channel.channel_type == "discord":
                webhook_url = channel.config.get("webhook_url", "")
                if webhook_url:
                    send_discord_notification(webhook_url, data)
            elif channel.channel_type == "email":
                email = channel.config.get("email", "")
                if email:
                    send_email_notification(email, data)
        except Exception as exc:
            logger.warning(
                "Notification failed for channel %s (%s): %s",
                channel.name, channel.channel_type, exc,
            )
            raise self.retry(exc=exc)
