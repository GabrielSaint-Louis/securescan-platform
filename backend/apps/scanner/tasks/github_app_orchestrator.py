"""Celery orchestrator for GitHub App-triggered PR scans.

When the GitHub App webhook fires on a pull_request event, this task:
1. Creates a Check Run (in_progress)
2. Clones the PR head commit
3. Dispatches the standard analyzer chord
4. On completion, posts inline review comments and updates the Check Run
"""

import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from celery import shared_task
from django.conf import settings

from ..services.language_detector import detect_languages, get_analyzers_for_languages
from .orchestrator import WORKSPACE_ROOT, _dispatch_analyzer_chord, _fail_scan

logger = logging.getLogger(__name__)


def _clone_pr_ref(clone_url: str, workspace: Path, installation_token: str, head_sha: str) -> None:
    """Clone a specific commit SHA using a GitHub App installation token."""
    env = os.environ.copy()

    # Create GIT_ASKPASS script for token auth
    askpass_fd, askpass_path = tempfile.mkstemp(prefix="git_askpass_", suffix=".sh")
    with os.fdopen(askpass_fd, "w") as f:
        f.write(f"#!/bin/sh\necho {installation_token}\n")
    os.chmod(askpass_path, 0o700)
    env["GIT_ASKPASS"] = askpass_path
    env["GIT_TERMINAL_PROMPT"] = "0"

    try:
        # Init, add remote, fetch the specific SHA, checkout
        subprocess.run(["git", "init", str(workspace)], capture_output=True, check=True, timeout=10, env=env)
        subprocess.run(
            ["git", "-C", str(workspace), "remote", "add", "origin", clone_url],
            capture_output=True, check=True, timeout=10, env=env,
        )
        subprocess.run(
            ["git", "-C", str(workspace), "fetch", "--depth", "1", "origin", head_sha],
            capture_output=True, check=True, timeout=120, env=env,
        )
        subprocess.run(
            ["git", "-C", str(workspace), "checkout", "FETCH_HEAD"],
            capture_output=True, check=True, timeout=30, env=env,
        )
    finally:
        if os.path.exists(askpass_path):
            os.unlink(askpass_path)


@shared_task(bind=True, max_retries=0)
def orchestrate_github_app_scan(self, scan_id: str) -> dict:
    """Full pipeline for a GitHub App PR scan."""
    from ..models import Scan  # noqa: PLC0415
    from ..services.github_app import create_check_run, get_installation_token  # noqa: PLC0415

    workspace = None

    try:
        scan = Scan.objects.get(id=scan_id)
        installation_id = scan.github_installation_id
        owner, repo = scan.github_repo_full_name.split("/", 1)

        # Step 1 — Create Check Run on GitHub
        scan.status = "cloning"
        scan.save(update_fields=["status"])

        try:
            check_run_id = create_check_run(
                installation_id, owner, repo, scan.github_head_sha,
                details_url=f"{settings.GITHUB_APP_FRONTEND_URL}/scans/{scan.id}" if hasattr(settings, "GITHUB_APP_FRONTEND_URL") else "",
            )
            scan.github_check_run_id = check_run_id
            scan.save(update_fields=["github_check_run_id"])
        except Exception:
            logger.warning("Failed to create Check Run for scan %s", scan_id, exc_info=True)

        # Step 2 — Clone the PR head SHA
        workspace = WORKSPACE_ROOT / str(scan_id)
        workspace.mkdir(parents=True, exist_ok=True)

        token = get_installation_token(installation_id)
        clone_url = f"https://x-access-token@github.com/{scan.github_repo_full_name}.git"
        _clone_pr_ref(clone_url, workspace, token, scan.github_head_sha)

        # Step 3 — Detect languages
        scan.status = "detecting"
        scan.save(update_fields=["status"])

        languages = detect_languages(workspace)
        scan.detected_languages = languages
        scan.workspace_path = str(workspace)
        scan.status = "scanning"
        scan.save(update_fields=["detected_languages", "workspace_path", "status"])

        # Step 4 — Dispatch analyzer chord (reuses existing infrastructure)
        _dispatch_analyzer_chord(str(scan_id), languages)

        return {"scan_id": scan_id, "status": "scanning", "languages": languages}

    except subprocess.TimeoutExpired:
        _fail_scan(scan_id, "Clone timed out", workspace)
        return {"scan_id": scan_id, "status": "failed"}
    except subprocess.CalledProcessError as exc:
        _fail_scan(scan_id, (exc.stderr or str(exc))[:500], workspace)
        return {"scan_id": scan_id, "status": "failed"}
    except Exception as exc:
        _fail_scan(scan_id, str(exc)[:500], workspace)
        raise


def _get_pr_diff_lines(installation_id: int, owner: str, repo: str, pr_number: int) -> dict[str, set[int]]:
    """Fetch the PR diff from GitHub and return a map of {file_path: {changed_line_numbers}}.

    Only includes added/modified lines so we only comment on code the PR author touched.
    """
    import re  # noqa: PLC0415

    import httpx  # noqa: PLC0415

    from ..services.github_app import GITHUB_API, get_installation_token  # noqa: PLC0415

    token = get_installation_token(installation_id)
    resp = httpx.get(
        f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr_number}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github.diff",
        },
        timeout=15.0,
    )
    if resp.status_code != 200:
        logger.warning("Failed to fetch PR diff: %s", resp.status_code)
        return {}

    diff_text = resp.text
    changed: dict[str, set[int]] = {}
    current_file = None

    for line in diff_text.split("\n"):
        # Detect file path: +++ b/path/to/file.py
        if line.startswith("+++ b/"):
            current_file = line[6:]
            changed[current_file] = set()
        # Detect hunk header: @@ -old,count +new,count @@
        elif line.startswith("@@") and current_file is not None:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) else 1
                for i in range(start, start + count):
                    changed[current_file].add(i)

    return changed


@shared_task
def post_github_app_results(scan_id: str) -> dict:
    """Post scan results back to GitHub as PR review comments and Check Run status."""
    from ..models import Finding, Scan  # noqa: PLC0415
    from ..services.github_app import complete_check_run, post_review_comments  # noqa: PLC0415

    try:
        scan = Scan.objects.get(id=scan_id)
        if not scan.github_installation_id:
            return {"scan_id": scan_id, "skipped": True}

        owner, repo = scan.github_repo_full_name.split("/", 1)
        installation_id = scan.github_installation_id

        all_findings = list(
            Finding.objects.filter(scan=scan)
            .exclude(status="false_positive")
            .order_by("severity", "file_path")
        )

        # Determine conclusion based on ALL findings (full repo scan)
        has_blockers = scan.critical_count > 0 or scan.high_count > 0
        conclusion = "failure" if has_blockers else "success"
        title = f"{'FAIL' if has_blockers else 'PASS'} — {scan.critical_count} critical, {scan.high_count} high, {scan.medium_count} medium, {scan.low_count} low"
        summary = (
            f"**SecureScan** analyzed the full repository and found **{scan.total_findings}** vulnerabilities.\n\n"
            f"| Severity | Count |\n|----------|-------|\n"
            f"| Critical | {scan.critical_count} |\n"
            f"| High | {scan.high_count} |\n"
            f"| Medium | {scan.medium_count} |\n"
            f"| Low | {scan.low_count} |\n\n"
            f"**Security Score:** {scan.security_score:.0f}/100"
        )

        # Update Check Run
        if scan.github_check_run_id:
            try:
                complete_check_run(
                    installation_id, owner, repo, scan.github_check_run_id,
                    conclusion=conclusion, title=title, summary=summary,
                )
            except Exception:
                logger.warning("Failed to update Check Run for scan %s", scan_id, exc_info=True)

        # Post PR review comments — only for findings on lines changed in the PR
        if scan.github_pr_number and all_findings:
            try:
                # Get the diff to know which files/lines were changed
                diff_lines = _get_pr_diff_lines(installation_id, owner, repo, scan.github_pr_number)

                # Filter findings to only those touching changed lines
                pr_findings = []
                for f in all_findings:
                    if not f.file_path or not f.line_start:
                        continue
                    changed = diff_lines.get(f.file_path)
                    if changed and f.line_start in changed:
                        pr_findings.append(f)

                if pr_findings:
                    sorted_findings = sorted(pr_findings, key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(f.severity, 4))
                    post_review_comments(
                        installation_id, owner, repo, scan.github_pr_number,
                        scan.github_head_sha, sorted_findings,
                    )
                    logger.info("Posted %d inline comments on PR #%s (filtered from %d total findings)", len(pr_findings), scan.github_pr_number, len(all_findings))
                else:
                    logger.info("No findings on changed lines in PR #%s — no inline comments posted", scan.github_pr_number)
            except Exception:
                logger.warning("Failed to post review comments for scan %s", scan_id, exc_info=True)

        return {"scan_id": scan_id, "conclusion": conclusion, "total_findings": len(all_findings)}

    except Exception as exc:
        logger.error("post_github_app_results failed for scan %s: %s", scan_id, exc)
        return {"scan_id": scan_id, "error": str(exc)}
