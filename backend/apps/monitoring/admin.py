from django.contrib import admin

from .models import InAppNotification, MonitoredRepo, NotificationChannel, ScanComparison


@admin.register(MonitoredRepo)
class MonitoredRepoAdmin(admin.ModelAdmin):
    list_display = ("repo_full_name", "user", "is_active", "last_security_score", "updated_at")
    list_filter = ("is_active",)
    search_fields = ("repo_full_name",)


@admin.register(NotificationChannel)
class NotificationChannelAdmin(admin.ModelAdmin):
    list_display = ("name", "channel_type", "user", "is_active", "created_at")
    list_filter = ("channel_type", "is_active")


@admin.register(ScanComparison)
class ScanComparisonAdmin(admin.ModelAdmin):
    list_display = ("monitored_repo", "score_delta", "new_findings_count", "fixed_findings_count", "created_at")


@admin.register(InAppNotification)
class InAppNotificationAdmin(admin.ModelAdmin):
    list_display = ("notif_type", "title", "user", "is_read", "created_at")
    list_filter = ("notif_type", "is_read")
    search_fields = ("title", "message")
