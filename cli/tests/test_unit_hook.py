"""Unit tests — hook config, helpers, template."""

import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from securescan.cli import HOOK_SCRIPT_TEMPLATE, _git_hooks_dir, _hook_path
from securescan.config import DEFAULT_CONFIG


# ── DEFAULT_CONFIG hook section ─────────────────────────────────────────

class TestHookConfig:
    def test_hook_section_exists(self):
        assert "hook" in DEFAULT_CONFIG

    def test_hook_default_type(self):
        assert DEFAULT_CONFIG["hook"]["type"] == "pre-commit"

    def test_hook_default_fail_on(self):
        assert DEFAULT_CONFIG["hook"]["fail_on"] == ["critical", "high"]

    def test_hook_default_timeout(self):
        assert DEFAULT_CONFIG["hook"]["timeout"] == 300


# ── HOOK_SCRIPT_TEMPLATE ────────────────────────────────────────────────

class TestHookTemplate:
    def test_template_contains_shebang(self):
        rendered = HOOK_SCRIPT_TEMPLATE.format(hook_type="pre-commit")
        assert rendered.startswith("#!/usr/bin/env sh")

    def test_template_contains_securescan_marker(self):
        rendered = HOOK_SCRIPT_TEMPLATE.format(hook_type="pre-commit")
        assert "SecureScan" in rendered

    def test_template_contains_hook_run(self):
        rendered = HOOK_SCRIPT_TEMPLATE.format(hook_type="pre-commit")
        assert "securescan hook run" in rendered

    def test_template_renders_hook_type(self):
        for ht in ("pre-commit", "pre-push"):
            rendered = HOOK_SCRIPT_TEMPLATE.format(hook_type=ht)
            assert f"SecureScan {ht} hook" in rendered

    def test_template_exit_code_forwarding(self):
        rendered = HOOK_SCRIPT_TEMPLATE.format(hook_type="pre-commit")
        assert "exit $?" in rendered


# ── _git_hooks_dir / _hook_path ─────────────────────────────────────────

class TestHookPaths:
    def test_git_hooks_dir_in_git_repo(self, git_repo):
        hooks_dir = _git_hooks_dir()
        # git rev-parse --git-dir may return relative ".git", resolve both
        assert hooks_dir.resolve() == (git_repo / ".git" / "hooks").resolve()

    def test_git_hooks_dir_fallback_outside_repo(self, tmp_path):
        old_cwd = os.getcwd()
        os.chdir(tmp_path)
        try:
            hooks_dir = _git_hooks_dir()
            # Falls back to cwd/.git/hooks when not in a git repo
            assert hooks_dir == tmp_path / ".git" / "hooks"
        finally:
            os.chdir(old_cwd)

    def test_hook_path_returns_correct_file(self, git_repo):
        path = _hook_path("pre-commit")
        assert path.name == "pre-commit"
        assert path.parent.name == "hooks"

    def test_hook_path_pre_push(self, git_repo):
        path = _hook_path("pre-push")
        assert path.name == "pre-push"
