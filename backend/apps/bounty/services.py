from datetime import date

from django.db import IntegrityError, transaction

from .models import BountyProfile, FixPointsClaim, PointsLog, SEVERITY_POINTS


def award_fix_points(user, finding):
    """Award points when a user generates a fix for a finding.

    Points are only awarded once per (user, project, file, rule).
    If the user deletes the scan and re-scans the same project,
    re-generating a fix will NOT grant points again.
    """
    base_points = SEVERITY_POINTS.get(finding.severity, 0)
    if base_points == 0:
        return

    # Identify the project via the scan's source_url
    source_url = finding.scan.source_url or ""

    today = date.today()

    with transaction.atomic():
        # Check / create the claim — if it already exists, skip awarding
        try:
            FixPointsClaim.objects.create(
                user=user,
                source_url=source_url,
                file_path=finding.file_path,
                rule_id=finding.rule_id,
            )
        except IntegrityError:
            # Already claimed — no points
            return

        profile, _ = BountyProfile.objects.select_for_update().get_or_create(user=user)

        # Update streak
        if profile.last_fix_date == today:
            pass  # Already fixed something today, streak unchanged
        elif profile.last_fix_date and (today - profile.last_fix_date).days == 1:
            profile.current_streak += 1
        else:
            profile.current_streak = 1

        profile.last_fix_date = today
        multiplier = profile.streak_multiplier
        final_points = int(base_points * multiplier)

        PointsLog.objects.create(
            user=user,
            event_type="fix",
            base_points=base_points,
            multiplier=multiplier,
            final_points=final_points,
            finding=finding,
        )

        old_level = profile.level
        profile.total_points += final_points
        profile.save()

        # Check for level up → in-app notification
        if profile.level != old_level:
            from apps.monitoring.services.in_app import notify_bounty_level_up  # noqa: PLC0415
            notify_bounty_level_up(user, profile.level)


def award_scan_points(user, scan):
    """Award flat +2 points when a user launches a scan."""
    with transaction.atomic():
        profile, _ = BountyProfile.objects.select_for_update().get_or_create(user=user)

        PointsLog.objects.create(
            user=user,
            event_type="scan",
            base_points=2,
            multiplier=1.0,
            final_points=2,
            scan=scan,
        )

        profile.total_points += 2
        profile.save()
