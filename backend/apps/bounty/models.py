import uuid

from django.conf import settings
from django.db import models

LEVEL_THRESHOLDS = [
    (3000, "Elite Defender"),
    (1500, "Sentinel"),
    (750, "Guardian"),
    (300, "Fixer"),
    (100, "Bug Hunter"),
    (0, "Rookie"),
]

SEVERITY_POINTS = {
    "info": 1,
    "low": 5,
    "medium": 10,
    "high": 25,
    "critical": 50,
}


class BountyProfile(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="bounty_profile",
    )
    total_points = models.IntegerField(default=0, db_index=True)
    current_streak = models.IntegerField(default=0)
    last_fix_date = models.DateField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-total_points"]

    def __str__(self):
        return f"{self.user.username} — {self.total_points} pts ({self.level})"

    @property
    def level(self) -> str:
        return next(name for pts, name in LEVEL_THRESHOLDS if self.total_points >= pts)

    @property
    def level_index(self) -> int:
        for i, (pts, _) in enumerate(reversed(LEVEL_THRESHOLDS)):
            if self.total_points >= pts:
                current = i
        return current

    @property
    def next_level_points(self) -> int | None:
        thresholds = list(reversed(LEVEL_THRESHOLDS))
        idx = self.level_index
        if idx < len(thresholds) - 1:
            return thresholds[idx + 1][0]
        return None

    @property
    def streak_multiplier(self) -> float:
        return min(1.0 + self.current_streak * 0.1, 2.0)


class PointsLog(models.Model):
    EVENT_CHOICES = [
        ("fix", "Fix Generated"),
        ("scan", "Scan Launched"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="points_logs",
    )
    event_type = models.CharField(max_length=10, choices=EVENT_CHOICES)
    base_points = models.IntegerField()
    multiplier = models.FloatField(default=1.0)
    final_points = models.IntegerField()
    finding = models.ForeignKey(
        "scanner.Finding",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
    )
    scan = models.ForeignKey(
        "scanner.Scan",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.user.username} +{self.final_points} ({self.event_type})"


class FixPointsClaim(models.Model):
    """Tracks which fix/file/project combos have already been rewarded.

    Prevents users from earning duplicate points by deleting a scan,
    re-scanning, and re-generating a fix for the same vulnerability.
    The unique constraint is on (user, source_url, file_path, rule_id).
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="fix_claims",
    )
    source_url = models.CharField(max_length=1000)
    file_path = models.CharField(max_length=1000)
    rule_id = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["user", "source_url", "file_path", "rule_id"],
                name="unique_fix_claim_per_vuln",
            ),
        ]

    def __str__(self):
        return f"{self.user.username} — {self.rule_id} @ {self.file_path}"
