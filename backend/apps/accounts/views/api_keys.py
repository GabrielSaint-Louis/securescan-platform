"""API Key and Webhook management views."""

from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.models import APIKey, Webhook


class APIKeyListCreateView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        keys = APIKey.objects.filter(user=request.user)
        return Response([
            {
                "id": str(k.id),
                "name": k.name,
                "prefix": k.prefix,
                "created_at": k.created_at.isoformat(),
                "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
                "is_active": k.is_active,
            }
            for k in keys
        ])

    def post(self, request):
        name = request.data.get("name", "Default")
        if APIKey.objects.filter(user=request.user).count() >= 5:
            return Response({"error": "Maximum 5 API keys allowed."}, status=400)

        api_key, raw_key = APIKey.generate(request.user, name=name)
        return Response({
            "id": str(api_key.id),
            "name": api_key.name,
            "prefix": api_key.prefix,
            "key": raw_key,  # Only returned once at creation
            "created_at": api_key.created_at.isoformat(),
        }, status=201)


class APIKeyDeleteView(APIView):
    permission_classes = [IsAuthenticated]

    def delete(self, request, pk):
        try:
            key = APIKey.objects.get(id=pk, user=request.user)
        except APIKey.DoesNotExist:
            return Response(status=404)
        key.delete()
        return Response(status=204)


class WebhookListCreateView(APIView):
    permission_classes = [IsAuthenticated]

    VALID_EVENTS = {"scan.completed", "scan.failed", "finding.critical"}

    def get(self, request):
        hooks = Webhook.objects.filter(user=request.user)
        return Response([
            {
                "id": str(h.id),
                "url": h.url,
                "events": h.events,
                "is_active": h.is_active,
                "secret": h.secret[:8] + "…",
                "created_at": h.created_at.isoformat(),
            }
            for h in hooks
        ])

    def post(self, request):
        url = request.data.get("url", "")
        events = request.data.get("events", [])

        if not url:
            return Response({"error": "url is required."}, status=400)
        if not events or not set(events).issubset(self.VALID_EVENTS):
            return Response({
                "error": f"events must be a subset of {sorted(self.VALID_EVENTS)}",
            }, status=400)

        if Webhook.objects.filter(user=request.user).count() >= 10:
            return Response({"error": "Maximum 10 webhooks allowed."}, status=400)

        hook = Webhook.objects.create(user=request.user, url=url, events=events)
        return Response({
            "id": str(hook.id),
            "url": hook.url,
            "events": hook.events,
            "secret": hook.secret,  # Full secret returned only at creation
            "created_at": hook.created_at.isoformat(),
        }, status=201)


class WebhookDeleteView(APIView):
    permission_classes = [IsAuthenticated]

    def delete(self, request, pk):
        try:
            hook = Webhook.objects.get(id=pk, user=request.user)
        except Webhook.DoesNotExist:
            return Response(status=404)
        hook.delete()
        return Response(status=204)
