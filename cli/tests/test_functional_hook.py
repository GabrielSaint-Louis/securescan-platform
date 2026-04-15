"""Functional tests — hook install / uninstall / status commands."""

import os
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner

from securescan.cli import hook_install, hook_status, hook_uninstall, main


class TestHookInstall:
    def test_install_creates_hook_file(self, runner, git_repo):
        result = runner.invoke(hook_install, ["--type", "pre-commit"])
        hook = git_repo / ".git" / "hooks" / "pre-commit"
        assert hook.exists()
        assert result.exit_code == 0

    def test_install_hook_is_executable(self, runner, git_repo):
        runner.invoke(hook_install, ["--type", "pre-commit"])
        hook = git_repo / ".git" / "hooks" / "pre-commit"
        mode = hook.stat().st_mode
        assert mode & stat.S_IXUSR  # owner executable

    def test_install_hook_content_has_shebang(self, runner, git_repo):
        runner.invoke(hook_install, ["--type", "pre-commit"])
        hook = git_repo / ".git" / "hooks" / "pre-commit"
        content = hook.read_text()
        assert content.startswith("#!/usr/bin/env sh")

    def test_install_hook_content_has_marker(self, runner, git_repo):
        runner.invoke(hook_install, ["--type", "pre-commit"])
        hook = git_repo / ".git" / "hooks" / "pre-commit"
        content = hook.read_text()
        assert "SecureScan pre-commit hook" in content

    def test_install_hook_content_has_run_command(self, runner, git_repo):
        runner.invoke(hook_install, ["--type", "pre-commit"])
        hook = git_repo / ".git" / "hooks" / "pre-commit"
        content = hook.read_text()
        assert "securescan hook run" in content

    def test_install_pre_push(self, runner, git_repo):
        result = runner.invoke(hook_install, ["--type", "pre-push"])
        hook = git_repo / ".git" / "hooks" / "pre-push"
        assert hook.exists()
        assert result.exit_code == 0
        assert "SecureScan pre-push hook" in hook.read_text()

    def test_install_default_type_is_pre_commit(self, runner, git_repo):
        result = runner.invoke(hook_install)
        hook = git_repo / ".git" / "hooks" / "pre-commit"
        assert hook.exists()

    def test_install_already_installed_noop(self, runner, git_repo):
        runner.invoke(hook_install, ["--type", "pre-commit"])
        result = runner.invoke(hook_install, ["--type", "pre-commit"])
        assert result.exit_code == 0
        assert "already installed" in result.stderr

    def test_install_foreign_hook_blocked(self, runner, git_repo):
        hooks_dir = git_repo / ".git" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        hook = hooks_dir / "pre-commit"
        hook.write_text("#!/bin/sh\necho 'my custom hook'")
        result = runner.invoke(hook_install, ["--type", "pre-commit"])
        assert result.exit_code == 1
        assert "already exists" in result.stderr

    def test_install_force_overwrites_foreign_hook(self, runner, git_repo):
        hooks_dir = git_repo / ".git" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        hook = hooks_dir / "pre-commit"
        hook.write_text("#!/bin/sh\necho 'my custom hook'")
        result = runner.invoke(hook_install, ["--type", "pre-commit", "--force"])
        assert result.exit_code == 0
        assert "SecureScan" in hook.read_text()

    def test_install_invalid_type(self, runner, git_repo):
        result = runner.invoke(hook_install, ["--type", "invalid"])
        assert result.exit_code == 1
        assert "Invalid hook type" in result.stderr

    def test_install_not_git_repo(self, runner, tmp_path):
        old_cwd = os.getcwd()
        os.chdir(tmp_path)
        try:
            result = runner.invoke(hook_install, ["--type", "pre-commit"])
            assert result.exit_code == 1
            assert "Not a git repository" in result.stderr
        finally:
            os.chdir(old_cwd)

    def test_install_output_mentions_no_verify(self, runner, git_repo):
        result = runner.invoke(hook_install, ["--type", "pre-commit"])
        assert "--no-verify" in result.stderr


class TestHookUninstall:
    def test_uninstall_removes_hook(self, runner, git_repo):
        runner.invoke(hook_install, ["--type", "pre-commit"])
        hook = git_repo / ".git" / "hooks" / "pre-commit"
        assert hook.exists()
        result = runner.invoke(hook_uninstall, ["--type", "pre-commit"])
        assert result.exit_code == 0
        assert not hook.exists()

    def test_uninstall_no_hook_found(self, runner, git_repo):
        result = runner.invoke(hook_uninstall, ["--type", "pre-commit"])
        assert result.exit_code == 0
        assert "No pre-commit hook found" in result.stderr

    def test_uninstall_refuses_foreign_hook(self, runner, git_repo):
        hooks_dir = git_repo / ".git" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        hook = hooks_dir / "pre-commit"
        hook.write_text("#!/bin/sh\necho 'foreign hook'")
        result = runner.invoke(hook_uninstall, ["--type", "pre-commit"])
        assert result.exit_code == 1
        assert "not installed by SecureScan" in result.stderr
        assert hook.exists()  # file not deleted

    def test_uninstall_pre_push(self, runner, git_repo):
        runner.invoke(hook_install, ["--type", "pre-push"])
        result = runner.invoke(hook_uninstall, ["--type", "pre-push"])
        assert result.exit_code == 0
        assert not (git_repo / ".git" / "hooks" / "pre-push").exists()


class TestHookStatus:
    def test_status_none_installed(self, runner, git_repo):
        result = runner.invoke(hook_status)
        assert result.exit_code == 0
        assert "pre-commit" in result.stderr
        assert "not installed" in result.stderr

    def test_status_pre_commit_installed(self, runner, git_repo):
        runner.invoke(hook_install, ["--type", "pre-commit"])
        result = runner.invoke(hook_status)
        # Should show pre-commit as installed
        lines = result.stderr.strip().splitlines()
        pre_commit_line = [l for l in lines if "pre-commit" in l][0]
        assert "installed" in pre_commit_line
        assert "not installed" not in pre_commit_line

    def test_status_both_installed(self, runner, git_repo):
        runner.invoke(hook_install, ["--type", "pre-commit"])
        runner.invoke(hook_install, ["--type", "pre-push"])
        result = runner.invoke(hook_status)
        lines = result.stderr.strip().splitlines()
        assert len(lines) == 2
        for line in lines:
            assert "not installed" not in line


class TestHookViaCLI:
    """Test hook commands through the main CLI group."""

    def test_hook_install_via_main(self, runner, git_repo):
        result = runner.invoke(main, ["hook", "install", "--type", "pre-commit"])
        hook = git_repo / ".git" / "hooks" / "pre-commit"
        assert hook.exists()

    def test_hook_status_via_main(self, runner, git_repo):
        result = runner.invoke(main, ["hook", "status"])
        assert result.exit_code == 0

    def test_hook_uninstall_via_main(self, runner, git_repo):
        runner.invoke(main, ["hook", "install", "--type", "pre-commit"])
        result = runner.invoke(main, ["hook", "uninstall", "--type", "pre-commit"])
        assert result.exit_code == 0
