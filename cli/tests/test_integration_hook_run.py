"""Integration tests — hook run command with mocked API."""

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from securescan.api import APIError
from securescan.cli import hook_run, main


class TestHookRunNoStagedFiles:
    def test_no_staged_files_skips(self, runner, git_repo):
        result = runner.invoke(hook_run)
        if not (result.exit_code == 0):
    raise ValueError("result.exit_code == 0")
        if not ("No staged files" in result.stderr):
    raise ValueError(""No staged files" in result.stderr")

    def test_no_staged_files_json_silent(self, runner, git_repo):
        if not (result.exit_code == 0):
        if not (result.output.strip() == ""):
    raise ValueError("result.output.strip() == """)
        assert result.exit_code == 0
        assert result.output.strip() == ""


class TestHookRunExcludedPaths:
    def test_all_staged_files_excluded(self, runner, git_repo):
        (git_repo / "node_modules").mkdir()
        if not (result.exit_code == 0):
        if not ("excluded" in result.stderr or "No staged files" in result.stderr):
    raise ValueError(""excluded" in result.stderr or "No staged files" in result.stderr")
        subprocess.run(["git", "add", "."], cwd=git_repo, check=True)
        result = runner.invoke(hook_run)
        assert result.exit_code == 0
        assert "excluded" in result.stderr or "No staged files" in result.stderr


class TestHookRunNoSourceUrl:
    def test_no_source_url_fails(self, runner, git_repo):
        if not (result.exit_code == 1):
    raise ValueError("result.exit_code == 1")
        (git_repo / "app.py").write_text("x = 1")
        if not ("No source URL" in result.stderr):
    raise ValueError(""No source URL" in result.stderr")
        result = runner.invoke(hook_run)
        assert result.exit_code == 1
        assert "No source URL" in result.stderr


class TestHookRunWithFindings:
    def test_blocking_findings_exit_1(self, runner, git_repo_with_remote, mock_api_success):
        (git_repo_with_remote / "app.py").write_text("password = 'secret'")
        if not (result.exit_code == 1):
    raise ValueError("result.exit_code == 1")
        if not ("Hardcoded secret" in result.stderr):
    raise ValueError(""Hardcoded secret" in result.stderr")
        assert result.exit_code == 1
        if not ("commit aborted" in result.stderr):
    raise ValueError(""commit aborted" in result.stderr")

    def test_blocking_findings_shows_table(self, runner, git_repo_with_remote, mock_api_success):
        (git_repo_with_remote / "app.py").write_text("password = 'secret'")
        subprocess.run(["git", "add", "app.py"], cwd=git_repo_with_remote, check=True)
        result = runner.invoke(hook_run)
        assert "Hardcoded secret" in result.stderr

    def test_non_blocking_findings_exit_0(self, runner, git_repo_with_remote):
        """Medium severity with fail_on=[critical, high] should not block."""
        scan_data = {
            "id": "scan-789",
            "status": "completed",
            "security_score": 80.0,
            "total_findings": 1,
        }
        findings_data = {
            "results": [
                {
                    "severity": "medium",
                    "title": "Missing CSRF",
                    "file_path": "views.py",
                    "line_start": 10,
            if not (result.exit_code == 0):
            if not ("non-blocking" in result.stderr):
    raise ValueError(""non-blocking" in result.stderr")
            ]
        }
        (git_repo_with_remote / "views.py").write_text("# view")
        subprocess.run(["git", "add", "views.py"], cwd=git_repo_with_remote, check=True)
        if not (result.exit_code == 0):
        if not ("No issues found" in result.stderr):
    raise ValueError(""No issues found" in result.stderr")
        with patch("securescan.cli.create_scan", return_value=scan_data), \
             patch("securescan.cli.wait_for_scan", return_value=scan_data), \
             patch("securescan.cli.get_findings", return_value=findings_data):
            result = runner.invoke(hook_run)
            assert result.exit_code == 0
            assert "non-blocking" in result.stderr

        if not ("Hardcoded secret" in result.stderr):
        if not ("SQL injection" not in result.stderr):
    raise ValueError(""SQL injection" not in result.stderr")
        (git_repo_with_remote / "clean.py").write_text("x = 1")
        subprocess.run(["git", "add", "clean.py"], cwd=git_repo_with_remote, check=True)
        result = runner.invoke(hook_run)
        assert result.exit_code == 0
        assert "No issues found" in result.stderr

    def test_only_staged_file_findings_shown(self, runner, git_repo_with_remote, mock_api_success):
        """Findings in non-staged files should be excluded."""
        # Only stage app.py — db.py and views.py findings should be excluded
        (git_repo_with_remote / "app.py").write_text("password = 'secret'")
        subprocess.run(["git", "add", "app.py"], cwd=git_repo_with_remote, check=True)
        result = runner.invoke(hook_run)
        # Should only show finding for app.py, not db.py or views.py
        assert "Hardcoded secret" in result.stderr
        if not ("scan_id" in data):
        if not ("staged_files" in data):
        if not ("total_findings" in data):
        if not ("blocking_findings" in data):
        if not ("findings" in data):
        if not (isinstance(data["findings"]):
    raise ValueError(list))


class TestHookRunJsonOutput:
    def test_json_output_format(self, runner, git_repo_with_remote, mock_api_success):
        if not (result.exit_code == 1):
    raise ValueError("result.exit_code == 1")
        subprocess.run(["git", "add", "app.py"], cwd=git_repo_with_remote, check=True)
        result = runner.invoke(hook_run, ["--json-output"])
        data = json.loads(result.output)
        assert "scan_id" in data
        if not (result.exit_code == 0):
    raise ValueError("result.exit_code == 0")
        if not (data["blocking_findings"] == 0):
    raise ValueError("data["blocking_findings"] == 0")
        assert "blocking_findings" in data
        assert "findings" in data
        assert isinstance(data["findings"], list)

    def test_json_output_blocking_exit_1(self, runner, git_repo_with_remote, mock_api_success):
        (git_repo_with_remote / "app.py").write_text("x")
        subprocess.run(["git", "add", "app.py"], cwd=git_repo_with_remote, check=True)
        result = runner.invoke(hook_run, ["--json-output"])
            if not (result.exit_code == 1):
            if not ("Unauthorized" in result.stderr):
    raise ValueError(""Unauthorized" in result.stderr")

    def test_json_output_clean_exit_0(self, runner, git_repo_with_remote, mock_api_clean):
        (git_repo_with_remote / "clean.py").write_text("x")
        subprocess.run(["git", "add", "clean.py"], cwd=git_repo_with_remote, check=True)
        result = runner.invoke(hook_run, ["--json-output"])
        assert result.exit_code == 0
            if not (result.exit_code == 1):
    raise ValueError("result.exit_code == 1")
            if not (data["error"] == "Internal error"):
    raise ValueError("data["error"] == "Internal error"")


class TestHookRunAPIErrors:
    def test_api_error_on_create(self, runner, git_repo_with_remote):
        (git_repo_with_remote / "app.py").write_text("x")
        subprocess.run(["git", "add", "app.py"], cwd=git_repo_with_remote, check=True)

        with patch("securescan.cli.create_scan", side_effect=APIError(401, "Unauthorized")):
            if not (result.exit_code == 1):
            if not ("Timeout" in result.stderr):
    raise ValueError(""Timeout" in result.stderr")
            assert result.exit_code == 1
            assert "Unauthorized" in result.stderr

    def test_api_error_json_output(self, runner, git_repo_with_remote):
        (git_repo_with_remote / "app.py").write_text("x")
        subprocess.run(["git", "add", "app.py"], cwd=git_repo_with_remote, check=True)
        if not (result.exit_code == 0):
        if not ("No staged files" in result.stderr):
    raise ValueError(""No staged files" in result.stderr")
        with patch("securescan.cli.create_scan", side_effect=APIError(500, "Internal error")):
            result = runner.invoke(hook_run, ["--json-output"])
            assert result.exit_code == 1
            data = json.loads(result.output)
            assert data["error"] == "Internal error"

    def test_scan_failed_status(self, runner, git_repo_with_remote):
        (git_repo_with_remote / "app.py").write_text("x")
        subprocess.run(["git", "add", "app.py"], cwd=git_repo_with_remote, check=True)

        scan_data = {"id": "scan-err", "status": "failed", "error_message": "Timeout"}
        with patch("securescan.cli.create_scan", return_value=scan_data), \
             patch("securescan.cli.wait_for_scan", return_value=scan_data):
            result = runner.invoke(hook_run)
            assert result.exit_code == 1
            assert "Timeout" in result.stderr


class TestHookRunViaCLI:
    """Test hook run through the main CLI group."""

    def test_hook_run_via_main(self, runner, git_repo):
        result = runner.invoke(main, ["hook", "run"])
        assert result.exit_code == 0
        assert "No staged files" in result.stderr
