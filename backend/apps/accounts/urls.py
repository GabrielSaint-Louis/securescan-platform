from django.urls import path

from .views.api_keys import (
    APIKeyDeleteView,
    APIKeyListCreateView,
    WebhookDeleteView,
    WebhookListCreateView,
)
from .views.github_app import (
    GitHubAppLinkView,
    GitHubAppStatusView,
    GitHubAppUnlinkView,
)
from .views.auth import (
    CookieTokenRefreshView,
    GithubAuthView,
    GithubReposView,
    GoogleAuthView,
    LoginView,
    LogoutView,
    MeView,
    PublicProfileView,
    SignupView,
    TokenObtainView,
    TokenRefreshBodyView,
)

urlpatterns = [
    path("signup/", SignupView.as_view()),
    path("login/", LoginView.as_view()),
    path("logout/", LogoutView.as_view()),
    path("token/", TokenObtainView.as_view(), name="token_obtain"),
    path("token/refresh/", CookieTokenRefreshView.as_view()),
    path("token/refresh/body/", TokenRefreshBodyView.as_view(), name="token_refresh_body"),
    path("me/", MeView.as_view()),
    path("profile/<str:username>/", PublicProfileView.as_view(), name="public-profile"),
    path("github/repos/", GithubReposView.as_view()),
    path("oauth/google/", GoogleAuthView.as_view()),
    path("oauth/github/", GithubAuthView.as_view()),
    # API Keys
    path("api-keys/", APIKeyListCreateView.as_view(), name="api-key-list-create"),
    path("api-keys/<uuid:pk>/", APIKeyDeleteView.as_view(), name="api-key-delete"),
    # Webhooks
    path("webhooks/", WebhookListCreateView.as_view(), name="webhook-list-create"),
    path("webhooks/<uuid:pk>/", WebhookDeleteView.as_view(), name="webhook-delete"),
    # GitHub App
    path("github-app/", GitHubAppStatusView.as_view(), name="github-app-status"),
    path("github-app/link/", GitHubAppLinkView.as_view(), name="github-app-link"),
    path("github-app/<int:installation_id>/", GitHubAppUnlinkView.as_view(), name="github-app-unlink"),
]
