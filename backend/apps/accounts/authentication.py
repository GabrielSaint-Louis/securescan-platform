from django.utils import timezone
from rest_framework.authentication import BaseAuthentication
from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.exceptions import InvalidToken, TokenError


class CookieJWTAuthentication(JWTAuthentication):
    """Read JWT from the ``access_token`` httpOnly cookie.

    Falls back to the standard ``Authorization: Bearer <token>`` header so
    that API clients (tests, mobile, etc.) still work.
    """

    def authenticate(self, request):
        # Try cookie first
        raw_token = request.COOKIES.get("access_token")
        if raw_token:
            try:
                validated_token = self.get_validated_token(raw_token)
                return self.get_user(validated_token), validated_token
            except (InvalidToken, TokenError, Exception):
                # Cookie is invalid/expired — don't block the request,
                # let AllowAny views through and IsAuthenticated views
                # fall back to header auth or return None.
                pass

        # Skip API keys — let APIKeyAuthentication handle them
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        if auth_header.startswith("Bearer sk_"):
            return None

        # Fallback to Authorization header
        return super().authenticate(request)


class APIKeyAuthentication(BaseAuthentication):
    """Authenticate via ``Authorization: Bearer sk_...`` API key."""

    keyword = "Bearer"

    def authenticate(self, request):
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        if not auth_header.startswith(f"{self.keyword} sk_"):
            return None

        raw_key = auth_header[len(self.keyword) + 1:]

        from apps.accounts.models import APIKey  # noqa: PLC0415
        result = APIKey.authenticate(raw_key)
        if result is None:
            return None

        user, api_key = result
        # Update last_used_at (fire and forget, no save overhead on every request)
        APIKey.objects.filter(pk=api_key.pk).update(last_used_at=timezone.now())
        return user, api_key
