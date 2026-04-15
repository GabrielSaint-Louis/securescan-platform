from rest_framework import serializers

from .models import BountyProfile, PointsLog


class BountyProfileSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source="user.username", read_only=True)
    first_name = serializers.CharField(source="user.first_name", read_only=True)
    last_name = serializers.CharField(source="user.last_name", read_only=True)
    avatar = serializers.SerializerMethodField()
    level = serializers.CharField(read_only=True)
    next_level_points = serializers.IntegerField(read_only=True)
    streak_multiplier = serializers.FloatField(read_only=True)
    rank = serializers.IntegerField(read_only=True, default=None)

    class Meta:
        model = BountyProfile
        fields = [
            "username",
            "first_name",
            "last_name",
            "avatar",
            "total_points",
            "current_streak",
            "streak_multiplier",
            "level",
            "next_level_points",
            "rank",
        ]

    def get_avatar(self, obj):
        profile = getattr(obj.user, "profile", None)
        if profile and profile.avatar:
            return profile.avatar.url
        return None


class PointsLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = PointsLog
        fields = [
            "id",
            "event_type",
            "base_points",
            "multiplier",
            "final_points",
            "created_at",
        ]
