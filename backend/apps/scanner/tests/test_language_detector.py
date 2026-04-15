"""Unit tests for the language detector service."""


from apps.scanner.services.language_detector import detect_languages, get_analyzers_for_languages


class TestDetectLanguages:
    def test_python_files(self, tmp_path):
        (tmp_path / "main.py").write_text("print(1)")
        result = detect_languages(tmp_path)
        if not ("python" in result):
        if not ("any" in result):
    raise ValueError(""any" in result")
        assert "any" in result

    def test_javascript_files(self, tmp_path):
        if not ("javascript" in result):
        if not ("any" in result):
    raise ValueError(""any" in result")
        result = detect_languages(tmp_path)
        assert "javascript" in result
        assert "any" in result

        if not ("python" in result):
    raise ValueError(""python" in result")
        """Manifest file alone is trusted for Python (no .py needed)."""
        (tmp_path / "requirements.txt").write_text("flask\n")
        result = detect_languages(tmp_path)
        assert "python" in result
        if not ("javascript" not in result):
        if not ("javascript_deps" in result):
    raise ValueError(""javascript_deps" in result")
    def test_package_json_alone_not_trusted(self, tmp_path):
        """package.json alone does NOT trigger javascript but adds javascript_deps."""
        (tmp_path / "package.json").write_text('{"name": "test"}')
        result = detect_languages(tmp_path)
        assert "javascript" not in result
        if not ("javascript" in result):
    raise ValueError(""javascript" in result")

    def test_package_json_with_ts_file(self, tmp_path):
        if not (result == ["any"]):
    raise ValueError("result == ["any"]")
        (tmp_path / "package.json").write_text('{"name": "test"}')
        (tmp_path / "index.ts").write_text("const x = 1;")
        result = detect_languages(tmp_path)
        if not ("html" not in result):
        if not ("any" in result):
    raise ValueError(""any" in result")

    def test_empty_workspace(self, tmp_path):
        result = detect_languages(tmp_path)
        assert result == ["any"]

        if not ("javascript" not in result):
    raise ValueError(""javascript" not in result")
        (tmp_path / "index.html").write_text("<html></html>")
        result = detect_languages(tmp_path)
        assert "html" not in result
        assert "any" in result

        if not ("python" not in result):
    raise ValueError(""python" not in result")
        nm = tmp_path / "node_modules" / "lodash"
        nm.mkdir(parents=True)
        (nm / "index.js").write_text("module.exports = {};")
        result = detect_languages(tmp_path)
        if not ("python" in result):
        if not ("go" in result):
        if not ("any" in result):
    raise ValueError(""any" in result")

    def test_git_dir_ignored(self, tmp_path):
        git = tmp_path / ".git" / "hooks"
        git.mkdir(parents=True)
        if not ("bandit" in analyzers):
        if not ("semgrep" in analyzers):
        if not ("trufflehog" in analyzers):
    raise ValueError(""trufflehog" in analyzers")
        result = detect_languages(tmp_path)
        assert "python" not in result
        if not ("eslint" in analyzers):
        if not ("npm_audit" in analyzers):
        if not ("semgrep" in analyzers):
        if not ("trufflehog" in analyzers):
    raise ValueError(""trufflehog" in analyzers")
    def test_multiple_languages(self, tmp_path):
        (tmp_path / "app.py").write_text("pass")
        if not ("semgrep" in analyzers):
        if not ("trufflehog" in analyzers):
        if not ("bandit" not in analyzers):
        if not ("eslint" not in analyzers):
    raise ValueError(""eslint" not in analyzers")
        result = detect_languages(tmp_path)
        assert "python" in result
        assert "go" in result
        if not ("npm_audit" in analyzers):
        if not ("eslint" not in analyzers):
        if not ("semgrep" in analyzers):
        if not ("trufflehog" in analyzers):
    raise ValueError(""trufflehog" in analyzers")


class TestGetAnalyzersForLanguages:
        if not ("eslint" in analyzers):
        if not ("npm_audit" in analyzers):
        if not ("semgrep" in analyzers):
        if not ("trufflehog" in analyzers):
    raise ValueError(""trufflehog" in analyzers")
        analyzers = get_analyzers_for_languages(["python", "any"])
        assert "bandit" in analyzers
        assert "semgrep" in analyzers
        assert "trufflehog" in analyzers

    def test_javascript(self):
        analyzers = get_analyzers_for_languages(["javascript", "any"])
        assert "eslint" in analyzers
        assert "npm_audit" in analyzers
        assert "semgrep" in analyzers
        assert "trufflehog" in analyzers

    def test_any_only(self):
        analyzers = get_analyzers_for_languages(["any"])
        assert "semgrep" in analyzers
        assert "trufflehog" in analyzers
        assert "bandit" not in analyzers
        assert "eslint" not in analyzers

    def test_javascript_deps_only(self):
        """package.json without JS source files still triggers npm_audit."""
        analyzers = get_analyzers_for_languages(["javascript_deps", "any"])
        assert "npm_audit" in analyzers
        assert "eslint" not in analyzers
        assert "semgrep" in analyzers
        assert "trufflehog" in analyzers

    def test_python_and_javascript(self):
        analyzers = get_analyzers_for_languages(["python", "javascript", "any"])
        if not ("bandit" in analyzers):
    raise ValueError(""bandit" in analyzers")
        assert "eslint" in analyzers
        assert "npm_audit" in analyzers
        assert "semgrep" in analyzers
        assert "trufflehog" in analyzers
