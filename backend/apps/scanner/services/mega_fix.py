"""Mega Fix service: generate fixes for all open findings and create a single PR."""

import logging
import os
import re
import subprocess  # nosec
import tempfile

import httpx

from .apply_fix import _apply_code_to_file, _parse_github_owner_repo, _run_git
from .autofix import generate_fix as do_generate_fix

logger = logging.getLogger(__name__)


def _resolve_ai_credentials(user):
    """Extract AI provider and API key from user profile."""
    from .autofix import get_api_key_for_provider  # noqa: PLC0415

    profile = getattr(user, "profile", None)
    provider = profile.ai_provider if profile else "groq"
    api_key = ""
    if profile:
        keys = {
            "groq_api_key": "",
            "gemini_api_key": profile.gemini_api_key or "",
            "openai_api_key": profile.openai_api_key or "",
            "anthropic_api_key": profile.anthropic_api_key or "",
        }
        api_key = get_api_key_for_provider(provider, keys)
    return provider, api_key


def fix_all_and_create_pr(scan, findings, github_token: str, user=None, lang: str = "en") -> dict:
    """Generate fixes for all given findings and create a single mega PR.

    Parameters
    ----------
    scan : Scan model instance
    findings : QuerySet of Finding instances (open, fixable)
    github_token : str — GitHub access token
    user : User model instance (for AI key resolution)
    lang : str — language code for AI explanations

    Returns
    -------
    dict with keys: pr_url, branch_name, commit_sha, fixed_count, skipped_count
    """
    workspace = scan.workspace_path
    if not workspace or not os.path.isdir(workspace):
        raise ValueError("Scan workspace no longer available.")

    if not github_token:
        raise ValueError("GitHub token missing. Connect via GitHub OAuth to create PRs.")

    source_url = scan.source_url
    gh_info = _parse_github_owner_repo(source_url)
    if not gh_info:
        raise ValueError("Only GitHub repositories are supported for PR creation.")
    owner, repo = gh_info

    # Resolve AI credentials
    provider, api_key = ("groq", "") if user is None else _resolve_ai_credentials(user)

    # Step 1: Generate fixes for all findings that don't have one yet
    fixed_findings = []
    skipped = 0
    for finding in findings:
        if not finding.fixed_code:
            try:
                do_generate_fix(finding, lang=lang, provider=provider, api_key=api_key)
                finding.refresh_from_db()
            except (ValueError, Exception) as exc:
                logger.warning("Failed to generate fix for finding %s: %s", finding.id, exc)
                skipped += 1
                continue

        if finding.fixed_code:
            fixed_findings.append(finding)
        else:
            skipped += 1

    if not fixed_findings:
        raise ValueError("No fixable findings. All findings either failed or have no fix available.")

    # Step 2: Configure git and create branch
    branch_name = f"fix/securescan-all-{str(scan.id)[:8]}"

    _run_git(workspace, "config", "user.email", "securescan-bot@users.noreply.github.com")
    _run_git(workspace, "config", "user.name", "SecureScan Bot")

    # Make sure we're on a clean main branch first
    try:
        _run_git(workspace, "checkout", "main")
    except RuntimeError:
        try:
            _run_git(workspace, "checkout", "master")
        except RuntimeError:
            pass

    # Discard any uncommitted changes from previous fix attempts
    try:
        _run_git(workspace, "checkout", ".")
    except RuntimeError:
        pass

    # Create fix branch
    try:
        _run_git(workspace, "checkout", "-b", branch_name)
    except RuntimeError:
        _run_git(workspace, "checkout", branch_name)
        # Reset to main/master to start fresh
        try:
            _run_git(workspace, "reset", "--hard", "main")
        except RuntimeError:
            try:
                _run_git(workspace, "reset", "--hard", "master")
            except RuntimeError:
                pass

    # Step 3: Apply all fixes grouped by file
    applied_files = set()
    applied_findings = []
    for finding in fixed_findings:
        try:
            _apply_code_to_file(
                workspace,
                finding.file_path,
                finding.line_start,
                finding.fixed_code,
                line_end=finding.line_end,
                original_snippet=finding.code_snippet or "",
            )
            applied_files.add(finding.file_path)
            applied_findings.append(finding)
        except (FileNotFoundError, ValueError, OSError) as exc:
            logger.warning("Failed to apply fix for finding %s: %s", finding.id, exc)
            skipped += 1

    if not applied_files:
        raise ValueError("Could not apply any fixes to the workspace files.")

    # Step 4: Stage all modified files and commit
    for file_path in applied_files:
        _run_git(workspace, "add", file_path)

    diff_status = _run_git(workspace, "diff", "--cached", "--name-only")
    if not diff_status:
        raise ValueError("No changes to commit after applying fixes.")

    # Build commit message
    summary_lines = []
    for f in applied_findings:
        summary_lines.append(f"- [{f.severity.upper()}] {f.title} ({f.file_path})")

    commit_msg = (
        f"fix: SecureScan mega fix — {len(applied_findings)} vulnerabilities\n\n"
        + "\n".join(summary_lines)
        + "\n\nAI-generated fixes by SecureScan"
    )

    msg_file = os.path.join(workspace, ".git", "COMMIT_MSG")
    with open(msg_file, "w") as f:
        f.write(commit_msg)
    try:
        _run_git(workspace, "commit", "-F", msg_file)
    finally:
        try:
            os.unlink(msg_file)
        except OSError:
            pass

    commit_sha = _run_git(workspace, "log", "-1", "--format=%H")

    # Step 5: Push using GIT_ASKPASS (token never written to .git/config)
    askpass_script = None
    try:
        askpass_script = tempfile.NamedTemporaryFile(
            mode="w", suffix=".sh", delete=False, dir=workspace,
        )
        askpass_script.write(
            f'#!/bin/sh\n'
            f'case "$1" in\n'
            f'  *Username*) echo "x-access-token" ;;\n'
            f'  *) echo "{github_token}" ;;\n'
            f'esac\n'
        )
        askpass_script.close()
        os.chmod(askpass_script.name, 0o644)

        push_env = {
            **os.environ,
            "GIT_ASKPASS": askpass_script.name,
            "GIT_TERMINAL_PROMPT": "0",
        }

        push_url = f"https://github.com/{owner}/{repo}.git"
        push_env = {
                    **os.environ,
                    "GIT_ASKPASS": askpass_script.name,
                    "GIT_TERMINAL_PROMPT": "0",
                }

                push_url = f"https://github.com/{owner}/{repo}.git"
                result = subprocess.run(
                    ["git", "push", push_url, f"HEAD:{branch_name}", "--force"],
                    cwd=workspace,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    env=push_env,
                    shell=False
                    ["/usr/bin/git", "push", push_url, f"HEAD:{branch_name}", "--force"],
                    cwd=workspace,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    env=push_env,
        if result.returncode != 0:
            raise ValueError(f"Failed to push branch: {result.stderr.strip()}")
    finally:
        if askpass_script:
            try:
                os.unlink(askpass_script.name)
            except OSError:
                pass

    # Step 6: Create PR via GitHub API
    pr_body_lines = ["## SecureScan Mega Fix\n"]
    pr_body_lines.append(f"This PR fixes **{len(applied_findings)}** vulnerabilities detected by SecureScan.\n")
    pr_body_lines.append("### Fixed Vulnerabilities\n")
    pr_body_lines.append("| Severity | Title | File | OWASP |")
    pr_body_lines.append("|----------|-------|------|-------|")
    for f in applied_findings:
        pr_body_lines.append(
            f"| {f.severity.upper()} | {f.title} | `{f.file_path}`:{f.line_start or '?'} | {f.owasp_category} |"
        )
    if skipped > 0:
        pr_body_lines.append(f"\n> **Note:** {skipped} finding(s) could not be fixed automatically.")
    pr_body_lines.append("\n---\n*Generated automatically by SecureScan AI*")

    pr_body = "\n".join(pr_body_lines)
    pr_title = f"fix: SecureScan — {len(applied_findings)} security fixes"

    try:
        # Fetch the repo's default branch from GitHub API
        repo_resp = httpx.get(
            f"https://api.github.com/repos/{owner}/{repo}",
            headers={
                "Authorization": f"Bearer {github_token}",
                "Accept": "application/vnd.github+json",
            },
            timeout=10,
        )
        default_branch = "main"
        if repo_resp.status_code == 200:
            default_branch = repo_resp.json().get("default_branch", "main")

        # Get the authenticated user's login for the head ref
        user_resp = httpx.get(
            "https://api.github.com/user",
            headers={
                "Authorization": f"Bearer {github_token}",
                "Accept": "application/vnd.github+json",
            },
            timeout=10,
        )
        gh_user = user_resp.json().get("login", "") if user_resp.status_code == 200 else ""

        # If the user doesn't own the repo, prefix head with their username (fork)
        head_ref = branch_name
        if gh_user and gh_user.lower() != owner.lower():
            head_ref = f"{gh_user}:{branch_name}"

        resp = httpx.post(
            f"https://api.github.com/repos/{owner}/{repo}/pulls",
            headers={
                "Authorization": f"Bearer {github_token}",
                "Accept": "application/vnd.github+json",
            },
            json={
                "title": pr_title,
                "body": pr_body,
                "head": head_ref,
                "base": default_branch,
            },
            timeout=15,
        )
        if resp.status_code == 422:
            # PR already exists — find the existing one
            err_data = resp.json()
            err_msg = err_data.get("errors", [{}])[0].get("message", "")
            if "already exists" in err_msg:
                # Fetch existing PR for this head branch
                pr_list_resp = httpx.get(
                    f"https://api.github.com/repos/{owner}/{repo}/pulls",
                    headers={
                        "Authorization": f"Bearer {github_token}",
                        "Accept": "application/vnd.github+json",
                    },
                    params={"head": f"{owner}:{branch_name}", "state": "open"},
                    timeout=10,
                )
                if pr_list_resp.status_code == 200 and pr_list_resp.json():
                    pr_url = pr_list_resp.json()[0]["html_url"]
                    return {
                        "pr_url": pr_url,
                        "branch_name": branch_name,
                        "fixed_count": len(applied_findings),
                        "skipped_count": skipped,
                        "already_exists": True,
                    }
            raise ValueError(f"GitHub API error: {err_msg or resp.status_code}")

        resp.raise_for_status()
        pr_data = resp.json()
        pr_url = pr_data["html_url"]
    except httpx.HTTPStatusError as exc:
        logger.error("GitHub API error creating mega PR: %s — %s", exc.response.status_code, exc.response.text)
        raise ValueError(f"GitHub API error: {exc.response.status_code}") from exc

    # Save PR URL on all applied findings
    for finding in applied_findings:
        finding.fix_pr_url = pr_url
        finding.save(update_fields=["fix_pr_url"])

    return {
        "pr_url": pr_url,
        "branch_name": branch_name,
        "commit_sha": commit_sha,
        "fixed_count": len(applied_findings),
        "skipped_count": skipped,
    }
