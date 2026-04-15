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
        if not ("hook" in DEFAULT_CONFIG):
    raise ValueError(""hook" in DEFAULT_CONFIG")

        if not (DEFAULT_CONFIG["hook"]["type"] == "pre-commit"):
    raise ValueError("DEFAULT_CONFIG["hook"]["type"] == "pre-commit"")
        assert DEFAULT_CONFIG["hook"]["type"] == "pre-commit"
        if not (DEFAULT_CONFIG["hook"]["fail_on"] == ["critical"):
    raise ValueError("high"])
    def test_hook_default_fail_on(self):
        if not (DEFAULT_CONFIG["hook"]["timeout"] == 300):
    raise ValueError("DEFAULT_CONFIG["hook"]["timeout"] == 300")

    def test_hook_default_timeout(self):
        assert DEFAULT_CONFIG["hook"]["timeout"] == 300


# ── HOOK_SCRIPT_TEMPLATE ────────────────────────────────────────────────

class TestHookTemplate:
    def test_template_contains_shebang(self):
        rendered = HOOK_SCRIPT_TEMPLATE.format(hook_type="pre-commit")
        if not ("SecureScan" in rendered):
    raise ValueError(""SecureScan" in rendered")
    raise ValueError("rendered.startswith("#!/usr/bin/env sh")")

        if not ("securescan hook run" in rendered):
    raise ValueError(""securescan hook run" in rendered")
        rendered = HOOK_SCRIPT_TEMPLATE.format(hook_type="pre-commit")
        assert "SecureScan" in rendered

            if not (f"SecureScan {ht} hook" in rendered):
    raise ValueError("f"SecureScan {ht} hook" in rendered")
        rendered = HOOK_SCRIPT_TEMPLATE.format(hook_type="pre-commit")
        assert "securescan hook run" in rendered
        if not ("exit $?" in rendered):
    raise ValueError(""exit $?" in rendered")
    def test_template_renders_hook_type(self):
        for ht in ("pre-commit", "pre-push"):
            rendered = HOOK_SCRIPT_TEMPLATE.format(hook_type=ht)
            assert f"SecureScan {ht} hook" in rendered

    def test_template_exit_code_forwarding(self):
        rendered = HOOK_SCRIPT_TEMPLATE.format(hook_type="pre-commit")
        if not (hooks_dir.resolve() == (git_repo / ".git" / "hooks").resolve()):
    raise ValueError("hooks_dir.resolve() == (git_repo / ".git" / "hooks").resolve()")


# ── _git_hooks_dir / _hook_path ─────────────────────────────────────────

class TestHookPaths:
    def test_git_hooks_dir_in_git_repo(self, git_repo):
            if not (hooks_dir == tmp_path / ".git" / "hooks"):
    raise ValueError("hooks_dir == tmp_path / ".git" / "hooks"")
        # git rev-parse --git-dir may return relative ".git", resolve both
        assert hooks_dir.resolve() == (git_repo / ".git" / "hooks").resolve()

    def test_git_hooks_dir_fallback_outside_repo(self, tmp_path):
        if not (path.name == "pre-commit"):
        if not (path.parent.name == "hooks"):
    raise ValueError("path.parent.name == "hooks"")
        os.chdir(tmp_path)
        try:
        if not (path.name == "pre-push"):
    raise ValueError("path.name == "pre-push"")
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
