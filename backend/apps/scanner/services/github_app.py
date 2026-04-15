"""GitHub App authentication and API service.

Handles JWT generation, installation token exchange, PR review comments,
and Check Run status updates.
"""

import hashlib
import hmac
import logging
import time

import httpx
import jwt
from django.conf import settings

logger = logging.getLogger(__name__)

GITHUB_API = "https://api.github.com"


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

def generate_app_jwt() -> str:
    """Create a JWT signed with the GitHub App's private key (RS256)."""
    now = int(time.time())
    payload = {
        "iat": now - 60,
        "exp": now + (10 * 60),
        "iss": settings.GITHUB_APP_ID,
    }
    return jwt.encode(payload, settings.GITHUB_APP_PRIVATE_KEY, algorithm="RS256")


def get_installation_token(installation_id: int) -> str:
    """Exchange the App JWT for a short-lived installation access token."""
    app_jwt = generate_app_jwt()
    resp = httpx.post(
        f"{GITHUB_API}/app/installations/{installation_id}/access_tokens",
        headers={
            "Authorization": f"Bearer {app_jwt}",
            "Accept": "application/vnd.github+json",
        },
        timeout=10.0,
    )
    resp.raise_for_status()
    return resp.json()["token"]


def verify_webhook_signature(payload_body: bytes, signature_header: str) -> bool:
    """Verify the webhook payload signature using HMAC-SHA256."""
    secret = settings.GITHUB_WEBHOOK_SECRET
    if not secret or not signature_header:
        return False
    expected = "sha256=" + hmac.new(
        secret.encode(), payload_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header)


# ---------------------------------------------------------------------------
# Check Runs
# ---------------------------------------------------------------------------

def create_check_run(installation_id: int, owner: str, repo: str, head_sha: str, details_url: str = "") -> int:
    """Create a GitHub Check Run (status=in_progress). Returns the check_run_id."""
    token = get_installation_token(installation_id)
    data = {
        "name": "SecureScan",
        "head_sha": head_sha,
        "status": "in_progress",
        "output": {
            "title": "Security scan in progress…",
            "summary": "SecureScan is analyzing your code for vulnerabilities.",
        },
    }
    if details_url:
        data["details_url"] = details_url

    resp = httpx.post(
        f"{GITHUB_API}/repos/{owner}/{repo}/check-runs",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
        },
        json=data,
        timeout=10.0,
    )
    resp.raise_for_status()
    return resp.json()["id"]


def complete_check_run(
    installation_id: int,
    owner: str,
    repo: str,
    check_run_id: int,
    conclusion: str,
    title: str,
    summary: str,
    details_url: str = "",
) -> None:
    """Update a Check Run to completed with a conclusion (success/failure)."""
    token = get_installation_token(installation_id)
    data = {
        "status": "completed",
        "conclusion": conclusion,
        "output": {"title": title, "summary": summary},
    }
    if details_url:
        data["details_url"] = details_url

    resp = httpx.patch(
        f"{GITHUB_API}/repos/{owner}/{repo}/check-runs/{check_run_id}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
        },
        json=data,
        timeout=10.0,
    )
    resp.raise_for_status()


# ---------------------------------------------------------------------------
# PR Review Comments
# ---------------------------------------------------------------------------

def post_review_comments(
    installation_id: int,
    owner: str,
    repo: str,
    pr_number: int,
    commit_sha: str,
    findings: list,
) -> None:
    """Post inline review comments on a PR for each finding with line info."""
    token = get_installation_token(installation_id)

    # Build review comments (max 30 to stay within API limits)
    comments = []
    for f in findings[:30]:
        if not f.file_path or not f.line_start:
            continue
        sev = f.severity.upper()
        body = f"**[{sev}]** {f.title} (`{f.tool}`)\n\n{f.description[:300]}"
        comments.append({
            "path": f.file_path,
            "line": f.line_start,
            "body": body,
        })

    if not comments:
        return

    # Count remaining findings not posted
    total_with_lines = sum(1 for f in findings if f.file_path and f.line_start)
    extra = total_with_lines - len(comments)

    event = "COMMENT"
    body = f"**SecureScan** found **{len(findings)}** vulnerabilities in this PR."
    if extra > 0:
        body += f"\n\n_{extra} additional findings not shown inline. View full results in the dashboard._"

    resp = httpx.post(
        f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr_number}/reviews",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
        },
        json={
            "commit_id": commit_sha,
            "body": body,
            "event": event,
            "comments": comments,
        },
        timeout=30.0,
    )
    if resp.status_code == 422:
        # GitHub rejects comments on lines not in the diff — post summary only
        logger.warning("GitHub rejected inline comments (lines not in diff), posting summary only")
        resp = httpx.post(
            f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr_number}/reviews",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
            },
            json={
                "commit_id": commit_sha,
                "body": body,
                "event": event,
                "comments": [],
            },
            timeout=10.0,
        )
    resp.raise_for_status()
