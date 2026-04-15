from django.contrib import admin

from .models import BountyProfile, FixPointsClaim, PointsLog


@admin.register(BountyProfile)
class BountyProfileAdmin(admin.ModelAdmin):
    list_display = ("user", "total_points", "level", "current_streak", "last_fix_date")
    list_filter = ("current_streak",)
    search_fields = ("user__username", "user__email")
    ordering = ("-total_points",)


@admin.register(PointsLog)
class PointsLogAdmin(admin.ModelAdmin):
    list_display = ("user", "event_type", "base_points", "multiplier", "final_points", "created_at")
    list_filter = ("event_type",)
    search_fields = ("user__username",)
    ordering = ("-created_at",)


@admin.register(FixPointsClaim)
class FixPointsClaimAdmin(admin.ModelAdmin):
    list_display = ("user", "source_url", "file_path", "rule_id", "created_at")
    search_fields = ("user__username", "rule_id", "file_path")
    ordering = ("-created_at",)
