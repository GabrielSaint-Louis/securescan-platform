"""Service for creating in-app notifications."""

import logging

from django.contrib.auth import get_user_model

from apps.monitoring.models import InAppNotification

User = get_user_model()
logger = logging.getLogger(__name__)


def notify(user, notif_type: str, title: str, message: str = "", link: str = ""):
    """Create an in-app notification for a user."""
    return InAppNotification.objects.create(
        user=user,
        notif_type=notif_type,
        title=title,
        message=message,
        link=link,
    )


def notify_scan_completed(user, scan):
    """Notify user that a scan completed."""
    score = scan.security_score or 0
    total = scan.total_findings or 0
    return notify(
        user,
        notif_type="scan_completed",
        title=f"Scan terminé — score {score:.0f}/100",
        message=f"{total} finding(s) détecté(s)",
        link=f"/scans/{scan.id}",
    )


def notify_scan_failed(user, scan):
    """Notify user that a scan failed."""
    return notify(
        user,
        notif_type="scan_failed",
        title="Scan échoué",
        message=scan.error_message or "Erreur inconnue",
        link=f"/scans/{scan.id}",
    )


def notify_new_critical(user, scan, count: int):
    """Notify user about new critical vulnerabilities."""
    return notify(
        user,
        notif_type="new_critical",
        title=f"{count} vulnérabilité(s) critique(s) détectée(s)",
        message=f"Scan de {scan.github_repo_full_name or 'votre projet'}",
        link=f"/scans/{scan.id}",
    )


def notify_new_high(user, scan, count: int):
    """Notify user about new high vulnerabilities."""
    return notify(
        user,
        notif_type="new_high",
        title=f"{count} vulnérabilité(s) high détectée(s)",
        message=f"Scan de {scan.github_repo_full_name or 'votre projet'}",
        link=f"/scans/{scan.id}",
    )


def notify_score_decreased(user, scan, delta: float):
    """Notify user that security score decreased."""
    return notify(
        user,
        notif_type="score_decreased",
        title=f"Score en baisse ({delta:+.1f} pts)",
        message=f"Scan de {scan.github_repo_full_name or 'votre projet'}",
        link=f"/scans/{scan.id}",
    )


def notify_bounty_level_up(user, new_level: str):
    """Notify user that they leveled up in the bounty system."""
    return notify(
        user,
        notif_type="bounty_level_up",
        title=f"Niveau atteint : {new_level} !",
        message="Continuez à corriger des vulnérabilités pour progresser",
        link=f"/profile/{user.username}",
    )
