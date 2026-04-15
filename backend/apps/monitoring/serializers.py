from rest_framework import serializers

from .models import InAppNotification, MonitoredRepo, NotificationChannel, ScanComparison


class MonitoredRepoSerializer(serializers.ModelSerializer):
    last_scan_status = serializers.CharField(source="last_scan.status", read_only=True, default=None)
    last_scan_date = serializers.DateTimeField(source="last_scan.completed_at", read_only=True, default=None)

    class Meta:
        model = MonitoredRepo
        fields = [
            "id", "repo_full_name", "github_installation_id", "default_branch",
            "is_active", "last_security_score", "last_scan_status", "last_scan_date",
            "scan_cooldown_minutes", "created_at", "updated_at",
        ]
        read_only_fields = ["id", "last_security_score", "created_at", "updated_at"]


class NotificationChannelSerializer(serializers.ModelSerializer):
    class Meta:
        model = NotificationChannel
        fields = [
            "id", "channel_type", "name", "config", "events",
            "is_active", "created_at",
        ]
        read_only_fields = ["id", "created_at"]

    def validate_config(self, value):
        channel_type = self.initial_data.get("channel_type", "")
        if channel_type in ("slack", "discord"):
            url = value.get("webhook_url", "")
            if not url or not url.startswith("https://"):
                raise serializers.ValidationError("A valid HTTPS webhook URL is required.")
        elif channel_type == "email":
            email = value.get("email", "")
            if not email or "@" not in email:
                raise serializers.ValidationError("A valid email address is required.")
        return value

    def validate_events(self, value):
        valid_events = {e[0] for e in NotificationChannel.EVENT_CHOICES}
        for event in value:
            if event not in valid_events:
                raise serializers.ValidationError(f"Invalid event: {event}")
        return value


class ScanComparisonSerializer(serializers.ModelSerializer):
    current_scan_id = serializers.UUIDField(source="current_scan.id", read_only=True)
    previous_scan_id = serializers.UUIDField(source="previous_scan.id", read_only=True, default=None)

    class Meta:
        model = ScanComparison
        fields = [
            "id", "previous_scan_id", "current_scan_id", "score_delta",
            "new_findings_count", "fixed_findings_count",
            "new_critical_count", "new_high_count", "created_at",
        ]


class InAppNotificationSerializer(serializers.ModelSerializer):
    icon = serializers.CharField(read_only=True)

    class Meta:
        model = InAppNotification
        fields = [
            "id", "notif_type", "title", "message", "link",
            "icon", "is_read", "created_at",
        ]
        read_only_fields = [
            "id", "notif_type", "title", "message", "link",
            "icon", "created_at",
        ]
