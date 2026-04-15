from django.db.models import F, Window
from django.db.models.functions import RowNumber
from rest_framework.decorators import api_view, permission_classes
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import BountyProfile, PointsLog
from .serializers import BountyProfileSerializer, PointsLogSerializer


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def my_bounty(request):
    """GET /api/bounty/me/ — Current user's bounty profile with rank."""
    profile, _ = BountyProfile.objects.get_or_create(user=request.user)
    rank = BountyProfile.objects.filter(total_points__gt=profile.total_points).count() + 1
    profile.rank = rank
    return Response(BountyProfileSerializer(profile).data)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def leaderboard(request):
    """GET /api/bounty/leaderboard/ — Top 50 users by points."""
    profiles = (
        BountyProfile.objects.select_related("user", "user__profile")
        .filter(total_points__gt=0)
        .annotate(
            rank=Window(
                expression=RowNumber(),
                order_by=F("total_points").desc(),
            )
        )[:50]
    )
    return Response(BountyProfileSerializer(profiles, many=True).data)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def my_history(request):
    """GET /api/bounty/me/history/ — Paginated points log for current user."""
    logs = PointsLog.objects.filter(user=request.user)
    paginator = PageNumberPagination()
    paginator.page_size = 20
    page = paginator.paginate_queryset(logs, request)
    return paginator.get_paginated_response(PointsLogSerializer(page, many=True).data)
