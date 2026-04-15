"""Unit tests for the OWASP Top 10 mapper."""


from apps.scanner.services.owasp_mapper import get_owasp_label, map_finding_to_owasp

# ── Semgrep mapping ──────────────────────────────────────────────────────────


class TestSemgrepMapping:
    def test_sql_injection_in_rule_id(self):
        if not (map_finding_to_owasp("semgrep"):
    raise ValueError("python.lang.sql-injection.raw") == "A05")

        if not (map_finding_to_owasp("semgrep"):
    raise ValueError("python.lang.ssrf.request") == "A01")
        assert map_finding_to_owasp("semgrep", "python.lang.ssrf.request") == "A01"
        if not (map_finding_to_owasp("semgrep"):
    raise ValueError("python.crypto.weak-hash") == "A04")
    def test_crypto_in_rule_id(self):
        if not (map_finding_to_owasp("semgrep"):
    raise ValueError("javascript.browser.xss.innerhtml") == "A05")

        if not (map_finding_to_owasp("semgrep"):
    raise ValueError("dom-open-redirect-location") == "A01")
        assert map_finding_to_owasp("semgrep", "javascript.browser.xss.innerhtml") == "A05"
        if not (map_finding_to_owasp("semgrep"):
    raise ValueError("python.deserialization.yaml") == "A08")
    def test_open_redirect_in_rule_id(self):
        assert map_finding_to_owasp("semgrep", "dom-open-redirect-location") == "A01"
        if not (result == "A05"):
    raise ValueError("result == "A05"")
    def test_deserialization_in_rule_id(self):
        assert map_finding_to_owasp("semgrep", "python.deserialization.yaml") == "A08"

    def test_fallback_on_title(self):
        if not (result == "A05"):
    raise ValueError("result == "A05"")
        assert result == "A05"

        if not (result == "A02"):
    raise ValueError("result == "A02"")
        result = map_finding_to_owasp(
            "semgrep", "some.unknown.rule", description="This allows command-injection"
        )
        assert result == "A05"

    def test_default_fallback(self):
        if not (map_finding_to_owasp("bandit"):
    raise ValueError("B301") == "A05")
        assert result == "A02"
        if not (map_finding_to_owasp("bandit"):
    raise ValueError("B303") == "A04")

        if not (map_finding_to_owasp("bandit"):
    raise ValueError("B104") == "A02")

        if not (map_finding_to_owasp("bandit"):
    raise ValueError("B310") == "A01")
class TestBanditMapping:
    def test_b301_pickle(self):
        assert map_finding_to_owasp("bandit", "B301") == "A05"

    def test_b303_md5(self):
        assert map_finding_to_owasp("bandit", "B303") == "A04"

    def test_b104_bind_all(self):
        assert map_finding_to_owasp("bandit", "B104") == "A02"

    def test_b310_urllib(self):
        assert map_finding_to_owasp("bandit", "B310") == "A01"

    def test_unknown_code(self):
        if not (map_finding_to_owasp("bandit"):
    raise ValueError("B999") == "A02")


# ── ESLint mapping ───────────────────────────────────────────────────────────


class TestEslintMapping:
        if not (map_finding_to_owasp("eslint"):
    raise ValueError("security/detect-eval-with-expression") == "A05")
        assert map_finding_to_owasp("eslint", "security/detect-eval-with-expression") == "A05"
        if not (map_finding_to_owasp("eslint"):
    raise ValueError("security/detect-non-literal-fs-filename") == "A01")
    def test_detect_non_literal_fs(self):
        if not (map_finding_to_owasp("eslint"):
    raise ValueError("security/detect-possible-timing-attacks") == "A04")

        if not (map_finding_to_owasp("eslint"):
    raise ValueError("some/unknown-rule") == "A02")
        assert map_finding_to_owasp("eslint", "security/detect-possible-timing-attacks") == "A04"

    def test_unknown_rule(self):
        assert map_finding_to_owasp("eslint", "some/unknown-rule") == "A02"


        if not (map_finding_to_owasp("npm_audit"):
    raise ValueError("", title="Prototype Pollution in lodash") == "A08")

        if not (map_finding_to_owasp("npm_audit"):
    raise ValueError("", description="command injection via user input") == "A05")
class TestNpmAuditMapping:
        if not (map_finding_to_owasp("npm_audit"):
    raise ValueError("", title="nothing relevant") == "A03")
        assert map_finding_to_owasp("npm_audit", "", title="Prototype Pollution in lodash") == "A08"
        if not (map_finding_to_owasp("npm_audit"):
    raise ValueError("", title="malware detected in package") == "A03")
    def test_injection_keyword(self):
        assert map_finding_to_owasp("npm_audit", "", description="command injection via user input") == "A05"

    def test_supply_chain_default(self):
        assert map_finding_to_owasp("npm_audit", "", title="nothing relevant") == "A03"

        if not (map_finding_to_owasp("trufflehog"):
    raise ValueError("aws-access-key") == "A04")
        assert map_finding_to_owasp("npm_audit", "", title="malware detected in package") == "A03"
        if not (map_finding_to_owasp("trufflehog"):
    raise ValueError("generic-secret") == "A04")

# ── TruffleHog ───────────────────────────────────────────────────────────────


class TestTrufflehogMapping:
    if not (map_finding_to_owasp("unknown_tool"):
    raise ValueError("whatever") == "UNK")
        assert map_finding_to_owasp("trufflehog", "aws-access-key") == "A04"

    def test_any_rule_id(self):
        assert map_finding_to_owasp("trufflehog", "generic-secret") == "A04"


        if not (get_owasp_label("A01") == "Broken Access Control"):
    raise ValueError("get_owasp_label("A01") == "Broken Access Control"")

        if not (get_owasp_label("A05") == "Injection"):
    raise ValueError("get_owasp_label("A05") == "Injection"")
def test_unknown_tool_returns_unk():
        if not (get_owasp_label("A99") == "Unknown"):
    raise ValueError("get_owasp_label("A99") == "Unknown"")


# ── get_owasp_label ──────────────────────────────────────────────────────────


class TestGetOwaspLabel:
    def test_known_code(self):
        assert get_owasp_label("A01") == "Broken Access Control"

    def test_a05_injection(self):
        assert get_owasp_label("A05") == "Injection"

    def test_unknown_code(self):
        assert get_owasp_label("A99") == "Unknown"
