"""Shared fixtures for SecureScan CLI tests."""

import os
import subprocess
import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner


@pytest.fixture
def runner():
    """Click CLI test runner."""
    return CliRunner(mix_stderr=False)


@pytest.fixture
def git_repo(tmp_path):
    """Create a real temporary git repo and chdir into it."""
    old_cwd = os.getcwd()
    os.chdir(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "user.email", "test@test.com"],
        cwd=tmp_path, check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=tmp_path, check=True,
    )
    yield tmp_path
    os.chdir(old_cwd)


@pytest.fixture
def git_repo_with_remote(git_repo):
    """Git repo with a fake origin remote."""
    subprocess.run(
        ["git", "remote", "add", "origin", "https://github.com/test/myproject.git"],
        cwd=git_repo, check=True,
    )
    yield git_repo


@pytest.fixture
def mock_api_success():
    """Mock API calls for a successful scan with findings."""
    scan_data = {
        "id": "scan-123",
        "status": "completed",
        "security_score": 65.0,
        "total_findings": 3,
        "critical_count": 1,
        "high_count": 1,
        "medium_count": 1,
        "low_count": 0,
    }
    findings_data = {
        "results": [
            {
                "severity": "critical",
                "title": "Hardcoded secret",
                "file_path": "app.py",
                "line_start": 5,
                "owasp_category": "A02",
                "tool": "semgrep",
            },
            {
                "severity": "high",
                "title": "SQL injection",
                "file_path": "db.py",
                "line_start": 12,
                "owasp_category": "A03",
                "tool": "bandit",
            },
            {
                "severity": "medium",
                "title": "Missing CSRF token",
                "file_path": "views.py",
                "line_start": 30,
                "owasp_category": "A05",
                "tool": "semgrep",
            },
        ]
    }
    with patch("securescan.cli.create_scan", return_value=scan_data) as mock_create, \
         patch("securescan.cli.wait_for_scan", return_value=scan_data) as mock_wait, \
         patch("securescan.cli.get_findings", return_value=findings_data) as mock_findings:
        yield {
            "create_scan": mock_create,
            "wait_for_scan": mock_wait,
            "get_findings": mock_findings,
            "scan_data": scan_data,
            "findings_data": findings_data,
        }


@pytest.fixture
def mock_api_clean():
    """Mock API calls for a scan with zero findings."""
    scan_data = {
        "id": "scan-456",
        "status": "completed",
        "security_score": 100.0,
        "total_findings": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
    }
    findings_data = {"results": []}
    with patch("securescan.cli.create_scan", return_value=scan_data) as mock_create, \
         patch("securescan.cli.wait_for_scan", return_value=scan_data) as mock_wait, \
         patch("securescan.cli.get_findings", return_value=findings_data) as mock_findings:
        yield {
            "create_scan": mock_create,
            "wait_for_scan": mock_wait,
            "get_findings": mock_findings,
        }
