import logging

from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import InAppNotification, MonitoredRepo, NotificationChannel, ScanComparison
from .serializers import (
    InAppNotificationSerializer,
    MonitoredRepoSerializer,
    NotificationChannelSerializer,
    ScanComparisonSerializer,
)

logger = logging.getLogger(__name__)


@extend_schema_view(
    list=extend_schema(tags=["Monitoring"]),
    create=extend_schema(tags=["Monitoring"]),
    retrieve=extend_schema(tags=["Monitoring"]),
    partial_update=extend_schema(tags=["Monitoring"]),
    destroy=extend_schema(tags=["Monitoring"]),
)
class MonitoredRepoViewSet(viewsets.ModelViewSet):
    serializer_class = MonitoredRepoSerializer
    permission_classes = [IsAuthenticated]
    http_method_names = ["get", "post", "patch", "delete"]

    def get_queryset(self):
        return MonitoredRepo.objects.filter(user=self.request.user)

    def perform_create(self, serializer):
        serializer.save(user=self.request.user)

    @extend_schema(tags=["Monitoring"], responses=ScanComparisonSerializer(many=True))
    @action(detail=True, methods=["get"], url_path="history")
    def history(self, request, pk=None):
        """List scan comparisons for a monitored repo."""
        repo = self.get_object()
        comparisons = ScanComparison.objects.filter(monitored_repo=repo)[:50]
        serializer = ScanComparisonSerializer(comparisons, many=True)
        return Response(serializer.data)


@extend_schema_view(
    list=extend_schema(tags=["Monitoring"]),
    create=extend_schema(tags=["Monitoring"]),
    retrieve=extend_schema(tags=["Monitoring"]),
    partial_update=extend_schema(tags=["Monitoring"]),
    destroy=extend_schema(tags=["Monitoring"]),
)
class NotificationChannelViewSet(viewsets.ModelViewSet):
    serializer_class = NotificationChannelSerializer
    permission_classes = [IsAuthenticated]
    http_method_names = ["get", "post", "patch", "delete"]

    def get_queryset(self):
        return NotificationChannel.objects.filter(user=self.request.user)

    def perform_create(self, serializer):
        serializer.save(user=self.request.user)

    @extend_schema(tags=["Monitoring"])
    @action(detail=True, methods=["post"], url_path="test")
    def test_notification(self, request, pk=None):
        """Send a test notification to verify the channel works."""
        channel = self.get_object()

        test_data = {
            "repo_full_name": "test/repository",
            "scan_id": "00000000-0000-0000-0000-000000000000",
            "scan_url": "",
            "score_delta": -5.0,
            "new_findings_count": 3,
            "fixed_findings_count": 1,
            "new_critical_count": 1,
            "new_high_count": 2,
            "previous_score": 85.0,
            "current_score": 80.0,
        }

        try:
            from .services.notifications import (  # noqa: PLC0415
                send_discord_notification,
                send_email_notification,
                send_slack_notification,
            )

            if channel.channel_type == "slack":
                send_slack_notification(channel.config.get("webhook_url", ""), test_data)
            elif channel.channel_type == "discord":
                send_discord_notification(channel.config.get("webhook_url", ""), test_data)
            elif channel.channel_type == "email":
                send_email_notification(channel.config.get("email", ""), test_data)

            return Response({"status": "sent"})
        except Exception as exc:
            logger.warning("Test notification failed: %s", exc)
            return Response(
                {"error": str(exc)},
                status=status.HTTP_502_BAD_GATEWAY,
            )


@extend_schema_view(
    list=extend_schema(tags=["Notifications"]),
    retrieve=extend_schema(tags=["Notifications"]),
    partial_update=extend_schema(tags=["Notifications"]),
    destroy=extend_schema(tags=["Notifications"]),
)
class InAppNotificationViewSet(viewsets.ModelViewSet):
    serializer_class = InAppNotificationSerializer
    permission_classes = [IsAuthenticated]
    http_method_names = ["get", "post", "patch", "delete"]

    def get_queryset(self):
        return InAppNotification.objects.filter(user=self.request.user)

    @extend_schema(tags=["Notifications"], responses={"200": {"type": "object", "properties": {"count": {"type": "integer"}}}})
    @action(detail=False, methods=["get"], url_path="unread-count")
    def unread_count(self, request):
        """Return number of unread notifications."""
        count = self.get_queryset().filter(is_read=False).count()
        return Response({"count": count})

    @extend_schema(tags=["Notifications"])
    @action(detail=True, methods=["post"], url_path="read")
    def mark_read(self, request, pk=None):
        """Mark a single notification as read."""
        notif = self.get_object()
        notif.is_read = True
        notif.save(update_fields=["is_read"])
        return Response(InAppNotificationSerializer(notif).data)

    @extend_schema(tags=["Notifications"])
    @action(detail=False, methods=["post"], url_path="read-all")
    def mark_all_read(self, request):
        """Mark all notifications as read."""
        updated = self.get_queryset().filter(is_read=False).update(is_read=True)
        return Response({"updated": updated})
