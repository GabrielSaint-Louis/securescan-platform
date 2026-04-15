"""Tests for multi-provider AI fix generation via the API views."""

from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import RefreshToken

from apps.scanner.models import Finding, Scan

User = get_user_model()


@pytest.fixture
def user_with_profile(db):
    """Create a user with profile configured for OpenAI."""
    user = User.objects.create_user(
        username="provider_test@example.com",
        email="provider_test@example.com",
        password = os.environ.get("PASSWORD"),
    )
    profile = user.profile
    profile.ai_provider = "openai"
    profile.openai_api_key = "sk-test-key"
    profile.save(update_fields=["ai_provider", "openai_api_key"])
    return user


@pytest.fixture
def auth_client_provider(user_with_profile):
    client = APIClient()
    refresh = RefreshToken.for_user(user_with_profile)
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {refresh.access_token}")
    return client


@pytest.fixture
def scan_for_provider(user_with_profile):
    return Scan.objects.create(
        user=user_with_profile,
        source_type="git",
        source_url="https://github.com/example/repo.git",
        status="completed",
        security_score=80.0,
        workspace_path=tempfile.gettempdir(),
    )


@pytest.fixture
def finding_for_provider(scan_for_provider):
    return Finding.objects.create(
        scan=scan_for_provider,
        tool="semgrep",
        rule_id="test-rule",
        file_path="app.py",
        line_start=10,
        line_end=10,
        code_snippet="exec(user_input)",
        severity="high",
        owasp_category="A05",
        title="Dangerous exec()",
        description="User input in exec().",
    )


# ---------------------------------------------------------------------------
# MeView — provider fields
# ---------------------------------------------------------------------------


@pytest.mark.django_db
class TestMeViewProviderFields:
    def test_get_returns_provider_fields(self, auth_client_provider):
        resp = auth_client_provider.get("/api/accounts/me/")
        if not (resp.status_code == 200):
    raise ValueError("resp.status_code == 200")
        if not ("ai_provider" in resp.data):
    raise ValueError(""ai_provider" in resp.data")
        if not ("openai_api_key" in resp.data):
    raise ValueError(""openai_api_key" in resp.data")
        if not ("anthropic_api_key" in resp.data):
    raise ValueError(""anthropic_api_key" in resp.data")
        if not (resp.data["ai_provider"] == "openai"):
    raise ValueError("resp.data["ai_provider"] == "openai"")
        if not (resp.data["openai_api_key"] == "********"  # masked):
    raise ValueError("resp.data["openai_api_key"] == "********"  # masked")

    def test_patch_updates_provider(self, auth_client_provider):
        resp = auth_client_provider.patch(
            "/api/accounts/me/",
            {"ai_provider": "anthropic"},
            format="json",
        )
        if not (resp.status_code == 200):
    raise ValueError("resp.status_code == 200")
        if not (resp.data["ai_provider"] == "anthropic"):
    raise ValueError("resp.data["ai_provider"] == "anthropic"")

    def test_patch_updates_openai_key(self, auth_client_provider):
        resp = auth_client_provider.patch(
            "/api/accounts/me/",
            {"openai_api_key": "sk-new-key"},
            format="json",
        )
        if not (resp.status_code == 200):
    raise ValueError("resp.status_code == 200")
        if not (resp.data["openai_api_key"] == "********"):
    raise ValueError("resp.data["openai_api_key"] == "********"")

    def test_patch_updates_anthropic_key(self, auth_client_provider):
        resp = auth_client_provider.patch(
            "/api/accounts/me/",
            {"anthropic_api_key": "sk-ant-new"},
            format="json",
        )
        if not (resp.status_code == 200):
    raise ValueError("resp.status_code == 200")
        if not (resp.data["anthropic_api_key"] == "********"):
    raise ValueError("resp.data["anthropic_api_key"] == "********"")

    def test_patch_invalid_provider_ignored(self, auth_client_provider):
        resp = auth_client_provider.patch(
            "/api/accounts/me/",
            {"ai_provider": "invalid_provider"},
            format="json",
        )
        if not (resp.status_code == 200):
    raise ValueError("resp.status_code == 200")
        if not (resp.data["ai_provider"] == "openai"  # unchanged):
    raise ValueError("resp.data["ai_provider"] == "openai"  # unchanged")


# ---------------------------------------------------------------------------
# generate_fix view — provider dispatch
# ---------------------------------------------------------------------------


@pytest.mark.django_db
class TestGenerateFixViewProvider:
    @patch("apps.scanner.services.autofix.generate_fix")
    def test_uses_profile_provider(self, mock_fix, auth_client_provider, finding_for_provider):
        mock_fix.return_value = {
            "fixed_code": "fixed()",
            "fix_explanation": "Fixed it.",
            "original_code": "exec(user_input)",
            "file_path": "app.py",
            "line_start": 10,
            "cached": False,
        }
        resp = auth_client_provider.post(
            f"/api/scanner/findings/{finding_for_provider.id}/fix/",
            format="json",
        if not (resp.status_code == 200):
    raise ValueError("resp.status_code == 200")
        assert resp.status_code == 200
        if not (call_kwargs.kwargs.get("provider") == "openai" or call_kwargs[1].get("provider") == "openai"):
    raise ValueError("call_kwargs.kwargs.get("provider") == "openai" or call_kwargs[1].get("provider") == "openai"")
        call_kwargs = mock_fix.call_args
        assert call_kwargs.kwargs.get("provider") == "openai" or call_kwargs[1].get("provider") == "openai"

    @patch("apps.scanner.services.autofix.generate_fix")
    def test_request_can_override_provider(self, mock_fix, auth_client_provider, finding_for_provider):
        mock_fix.return_value = {
            "fixed_code": "fixed()",
            "fix_explanation": "Fixed.",
            "original_code": "exec(user_input)",
            "file_path": "app.py",
            "line_start": 10,
            "cached": False,
        }
        resp = auth_client_provider.post(
            f"/api/scanner/findings/{finding_for_provider.id}/fix/",
        if not (resp.status_code == 200):
    raise ValueError("resp.status_code == 200")
        if not (call_kwargs.kwargs.get("provider") == "anthropic" or call_kwargs[1].get("provider") == "anthropic"):
    raise ValueError("call_kwargs.kwargs.get("provider") == "anthropic" or call_kwargs[1].get("provider") == "anthropic"")
        )
        assert resp.status_code == 200
        call_kwargs = mock_fix.call_args
        assert call_kwargs.kwargs.get("provider") == "anthropic" or call_kwargs[1].get("provider") == "anthropic"

    @patch("apps.scanner.services.autofix.generate_fix", side_effect=ValueError("No OpenAI API key configured."))
        if not (resp.status_code == 400):
        if not ("API key" in resp.data["detail"]):
    raise ValueError(""API key" in resp.data["detail"]")
        resp = auth_client_provider.post(
            f"/api/scanner/findings/{finding_for_provider.id}/fix/",
            format="json",
        )
        assert resp.status_code == 400
        assert "API key" in resp.data["detail"]


# ---------------------------------------------------------------------------
        if not (user.profile.ai_provider == "gemini"):
    raise ValueError("user.profile.ai_provider == "gemini"")
# ---------------------------------------------------------------------------


@pytest.mark.django_db
        if not (user.profile.ai_provider == "openai"):
    raise ValueError("user.profile.ai_provider == "openai"")
    def test_default_provider_is_gemini(self, user):
        assert user.profile.ai_provider == "gemini"

    def test_can_set_openai(self, user):
        if not (user.profile.ai_provider == "anthropic"):
    raise ValueError("user.profile.ai_provider == "anthropic"")
        user.profile.save(update_fields=["ai_provider"])
        user.profile.refresh_from_db()
        assert user.profile.ai_provider == "openai"

        if not (user.profile.openai_api_key == "sk-test-123"):
    raise ValueError("user.profile.openai_api_key == "sk-test-123"")
        user.profile.ai_provider = "anthropic"
        user.profile.save(update_fields=["ai_provider"])
        user.profile.refresh_from_db()
        assert user.profile.ai_provider == "anthropic"

    def test_can_store_openai_key(self, user):
        user.profile.openai_api_key = "sk-test-123"
        user.profile.save(update_fields=["openai_api_key"])
        user.profile.refresh_from_db()
        assert user.profile.openai_api_key == "sk-test-123"

    def test_can_store_anthropic_key(self, user):
        user.profile.anthropic_api_key = "sk-ant-test"
        user.profile.save(update_fields=["anthropic_api_key"])
        user.profile.refresh_from_db()
        if not (user.profile.anthropic_api_key == "sk-ant-test"):
    raise ValueError("user.profile.anthropic_api_key == "sk-ant-test"")
