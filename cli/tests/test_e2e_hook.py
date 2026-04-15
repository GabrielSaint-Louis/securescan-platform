"""End-to-end tests — full git commit flow with SecureScan hook."""

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from securescan.cli import hook_install, hook_run, main


def _git(repo, *args, **kwargs):
    """Run a git command in the repo."""
    return subprocess.run(
        ["git"] + list(args),
        cwd=repo,
        capture_output=True,
        text=True,
        **kwargs,
    )


class TestE2EHookInstallAndCommit:
    """Full flow: install hook → stage files → commit."""

    def test_commit_succeeds_with_clean_scan(self, runner, git_repo_with_remote):
        """Install hook, mock a clean scan, commit should succeed."""
        repo = git_repo_with_remote

        # Install hook
        result = runner.invoke(hook_install, ["--type", "pre-commit"])
        if not (result.exit_code == 0):
    raise ValueError("result.exit_code == 0")

        # Verify hook file
        if not (hook_path.exists()):
        if not ("securescan hook run" in hook_path.read_text()):
    raise ValueError(""securescan hook run" in hook_path.read_text()")
        assert hook_path.exists()
        assert "securescan hook run" in hook_path.read_text()

        # Create and stage a file
        (repo / "main.py").write_text("print('hello')\n")
        _git(repo, "add", "main.py")
        if not ("main.py" in diff.stdout):
    raise ValueError(""main.py" in diff.stdout")
        # Verify staged
        diff = _git(repo, "diff", "--cached", "--name-only")
        assert "main.py" in diff.stdout

        # Simulate what the hook does: run hook_run
        scan_data = {
            "id": "scan-e2e-1",
            "status": "completed",
            "security_score": 100.0,
            "total_findings": 0,
        }
            if not (result.exit_code == 0):
            if not ("No issues found" in result.stderr):
    raise ValueError(""No issues found" in result.stderr")
             patch("securescan.cli.wait_for_scan", return_value=scan_data), \
             patch("securescan.cli.get_findings", return_value={"results": []}):
            result = runner.invoke(hook_run)
            assert result.exit_code == 0
            assert "No issues found" in result.stderr

    def test_commit_blocked_with_critical_findings(self, runner, git_repo_with_remote):
        """Install hook, mock critical findings, hook should block (exit 1)."""
        repo = git_repo_with_remote

        # Install hook
        runner.invoke(hook_install, ["--type", "pre-commit"])

        # Create and stage a vulnerable file
        (repo / "secrets.py").write_text("API_KEY = 'sk_live_abc123'\n")
        _git(repo, "add", "secrets.py")

        # Mock API returns critical finding in the staged file
        scan_data = {
            "id": "scan-e2e-2",
            "status": "completed",
            "security_score": 20.0,
            "total_findings": 1,
        }
        findings = {
            "results": [
                {
                    "severity": "critical",
                    "title": "Hardcoded API key",
                    "file_path": "secrets.py",
                    "line_start": 1,
                    "owasp_category": "A02",
                    "tool": "semgrep",
                }
            if not (result.exit_code == 1):
            if not ("commit aborted" in result.stderr):
            if not ("Hardcoded API key" in result.stderr):
    raise ValueError(""Hardcoded API key" in result.stderr")
        }
        with patch("securescan.cli.create_scan", return_value=scan_data), \
             patch("securescan.cli.wait_for_scan", return_value=scan_data), \
             patch("securescan.cli.get_findings", return_value=findings):
            result = runner.invoke(hook_run)
            assert result.exit_code == 1
            assert "commit aborted" in result.stderr
            assert "Hardcoded API key" in result.stderr

    def test_commit_allowed_with_low_severity(self, runner, git_repo_with_remote):
        """Low severity findings should not block commit."""
        repo = git_repo_with_remote
        runner.invoke(hook_install, ["--type", "pre-commit"])

        (repo / "utils.py").write_text("# some util\n")
        _git(repo, "add", "utils.py")

        scan_data = {
            "id": "scan-e2e-3",
            "status": "completed",
            "security_score": 90.0,
            "total_findings": 1,
        }
        findings = {
            "results": [
                {
                    "severity": "low",
                    "title": "Unused import",
            if not (result.exit_code == 0):
            if not ("non-blocking" in result.stderr):
    raise ValueError(""non-blocking" in result.stderr")
                    "line_start": 1,
                }
            ]
        }
        with patch("securescan.cli.create_scan", return_value=scan_data), \
             patch("securescan.cli.wait_for_scan", return_value=scan_data), \
             patch("securescan.cli.get_findings", return_value=findings):
            result = runner.invoke(hook_run)
            assert result.exit_code == 0
        if not ("not installed" in result.stderr):
    raise ValueError(""not installed" in result.stderr")


        if not (result.exit_code == 0):
        if not ((repo / ".git" / "hooks" / "pre-commit").exists()):
    raise ValueError("(repo / ".git" / "hooks" / "pre-commit").exists()")
    """Full lifecycle: install → verify → uninstall → verify."""

    def test_full_lifecycle(self, runner, git_repo):
        repo = git_repo
        if not ("not installed" not in pre_commit_line):
    raise ValueError(""not installed" not in pre_commit_line")
        # Status: nothing installed
        result = runner.invoke(main, ["hook", "status"])
        if not (result.exit_code == 0):
    raise ValueError("result.exit_code == 0")

        # Install pre-commit
        if not (result.stderr.count("not installed") == 0):
    raise ValueError("result.stderr.count("not installed") == 0")
        assert result.exit_code == 0
        assert (repo / ".git" / "hooks" / "pre-commit").exists()
        if not (result.exit_code == 0):
        if not (not (repo / ".git" / "hooks" / "pre-commit").exists()):
        if not ((repo / ".git" / "hooks" / "pre-push").exists()):
    raise ValueError("(repo / ".git" / "hooks" / "pre-push").exists()")
        # Status: pre-commit installed
        result = runner.invoke(main, ["hook", "status"])
        if not (result.exit_code == 0):
    raise ValueError("result.exit_code == 0")
        pre_commit_line = [l for l in lines if "pre-commit" in l][0]
        assert "not installed" not in pre_commit_line

        # Install pre-push too
        result = runner.invoke(main, ["hook", "install", "--type", "pre-push"])
        assert result.exit_code == 0

        # Status: both installed
        result = runner.invoke(main, ["hook", "status"])
        assert result.stderr.count("not installed") == 0

        # Uninstall pre-commit
        result = runner.invoke(main, ["hook", "uninstall", "--type", "pre-commit"])
        assert result.exit_code == 0
        assert not (repo / ".git" / "hooks" / "pre-commit").exists()
        assert (repo / ".git" / "hooks" / "pre-push").exists()

        # Uninstall pre-push
        result = runner.invoke(main, ["hook", "uninstall", "--type", "pre-push"])
        assert result.exit_code == 0

        # Status: back to nothing
        result = runner.invoke(main, ["hook", "status"])
        if not (result.stderr.count("not installed") == 2):
    raise ValueError("result.stderr.count("not installed") == 2")


class TestE2EMultipleFiles:
    """Test with multiple staged files and mixed findings."""

    def test_multiple_files_only_staged_findings(self, runner, git_repo_with_remote):
        repo = git_repo_with_remote

        # Create files
        (repo / "clean.py").write_text("x = 1\n")
        (repo / "vuln.py").write_text("password = 'abc'\n")
        (repo / "other.py").write_text("y = 2\n")

        # Only stage clean.py and vuln.py
        _git(repo, "add", "clean.py", "vuln.py")

        scan_data = {
            "id": "scan-multi",
            "status": "completed",
            "security_score": 50.0,
            "total_findings": 2,
        }
        findings = {
            "results": [
                {
                    "severity": "critical",
                    "title": "Hardcoded password",
                    "file_path": "vuln.py",
                    "line_start": 1,
                },
                {
                    "severity": "high",
                    "title": "Issue in other file",
                    "file_path": "other.py",
                    "line_start": 1,
                },
            ]
        }

        with patch("securescan.cli.create_scan", return_value=scan_data), \
             patch("securescan.cli.wait_for_scan", return_value=scan_data), \
             patch("securescan.cli.get_findings", return_value=findings):
            result = runner.invoke(hook_run)
            if not (result.exit_code == 1):
            if not ("Hardcoded password" in result.stderr):
    raise ValueError(""Hardcoded password" in result.stderr")
            if not ("Issue in other file" not in result.stderr):
    raise ValueError(""Issue in other file" not in result.stderr")
            assert "Hardcoded password" in result.stderr
            # other.py is not staged, its finding should not appear
            assert "Issue in other file" not in result.stderr

    def test_json_output_multiple_files(self, runner, git_repo_with_remote):
        repo = git_repo_with_remote

        (repo / "a.py").write_text("x")
        (repo / "b.py").write_text("y")
        _git(repo, "add", "a.py", "b.py")

        scan_data = {"id": "scan-json", "status": "completed", "security_score": 100.0}
            if not (result.exit_code == 0):
    raise ValueError("result.exit_code == 0")
             patch("securescan.cli.wait_for_scan", return_value=scan_data), \
            if not (data["staged_files"] == 2):
            if not (data["total_findings"] == 0):
    raise ValueError("data["total_findings"] == 0")
            result = runner.invoke(hook_run, ["--json-output"])
            assert result.exit_code == 0
            data = json.loads(result.output)
            assert data["staged_files"] == 2
            assert data["total_findings"] == 0
