"""Views for linking/unlinking GitHub App installations to user accounts."""

from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.models import GitHubAppInstallation


class GitHubAppStatusView(APIView):
    """GET /api/accounts/github-app/ — List user's linked GitHub App installations."""
    permission_classes = [IsAuthenticated]

    def get(self, request):
        installations = GitHubAppInstallation.objects.filter(user=request.user, is_active=True)
        data = [
            {
                "id": str(inst.id),
                "installation_id": inst.installation_id,
                "account_login": inst.account_login,
                "account_type": inst.account_type,
                "installed_at": inst.installed_at.isoformat(),
            }
            for inst in installations
        ]
        return Response(data)


class GitHubAppLinkView(APIView):
    """POST /api/accounts/github-app/link/ — Link a GitHub App installation to the current user."""
    permission_classes = [IsAuthenticated]

    def post(self, request):
        installation_id = request.data.get("installation_id")
        if not installation_id:
            return Response({"detail": "installation_id is required."}, status=status.HTTP_400_BAD_REQUEST)

        try:
            inst = GitHubAppInstallation.objects.get(installation_id=installation_id)
        except GitHubAppInstallation.DoesNotExist:
            # The installation webhook might not have arrived yet — create a placeholder
            inst = GitHubAppInstallation.objects.create(
                installation_id=installation_id,
                account_login=request.data.get("account_login", ""),
                account_type="User",
            )

        if inst.user and inst.user != request.user:
            return Response({"detail": "This installation is already linked to another user."}, status=status.HTTP_409_CONFLICT)

        inst.user = request.user
        inst.save(update_fields=["user"])

        return Response({
            "id": str(inst.id),
            "installation_id": inst.installation_id,
            "account_login": inst.account_login,
            "linked": True,
        })


class GitHubAppUnlinkView(APIView):
    """DELETE /api/accounts/github-app/<installation_id>/ — Unlink an installation."""
    permission_classes = [IsAuthenticated]

    def delete(self, request, installation_id):
        try:
            inst = GitHubAppInstallation.objects.get(installation_id=installation_id, user=request.user)
        except GitHubAppInstallation.DoesNotExist:
            return Response({"detail": "Installation not found."}, status=status.HTTP_404_NOT_FOUND)

        inst.user = None
        inst.save(update_fields=["user"])
        return Response(status=status.HTTP_204_NO_CONTENT)
