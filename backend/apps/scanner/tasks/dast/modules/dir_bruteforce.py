"""DAST module: Directory/File Bruteforce (OWASP A01)."""

import logging
from urllib.parse import urljoin

import httpx

from ..crawler import CrawlResult

logger = logging.getLogger(__name__)

# Common sensitive paths to check
SENSITIVE_PATHS = [
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/.gitignore",
    "/.svn/entries",
    "/.htaccess",
    "/.htpasswd",
    "/admin/",
    "/admin/login/",
    "/wp-admin/",
    "/wp-login.php",
    "/administrator/",
    "/phpmyadmin/",
    "/phpinfo.php",
    "/server-status",
    "/server-info",
    "/.DS_Store",
    "/robots.txt",
    "/sitemap.xml",
    "/crossdomain.xml",
    "/backup/",
    "/backup.sql",
    "/backup.zip",
    "/database.sql",
    "/dump.sql",
    "/config.php",
    "/config.yml",
    "/config.json",
    "/wp-config.php",
    "/web.config",
    "/.well-known/security.txt",
    "/api/",
    "/api/v1/",
    "/api/docs",
    "/swagger.json",
    "/swagger-ui/",
    "/graphql",
    "/debug/",
    "/trace",
    "/elmah.axd",
    "/console/",
    # Additional sensitive paths
    "/test/",
    "/test.php",
    "/info.php",
    "/cgi-bin/",
    "/cgi-bin/test.cgi",
    "/tmp/",
    "/temp/",
    "/uploads/",
    "/upload/",
    "/files/",
    "/private/",
    "/includes/",
    "/inc/",
    "/old/",
    "/bak/",
    "/db/",
    "/sql/",
    "/logs/",
    "/log/",
    "/error_log",
    "/access_log",
    "/debug.log",
    "/.bash_history",
    "/.ssh/",
    "/wp-config.php.bak",
    "/config.php.bak",
    "/config.old",
    "/.env.backup",
    "/.env.local",
    "/.env.production",
    "/composer.json",
    "/package.json",
    "/Gruntfile.js",
    "/Gulpfile.js",
    "/Dockerfile",
    "/docker-compose.yml",
    "/.dockerenv",
    "/Makefile",
    "/Vagrantfile",
    "/credentials.json",
    "/secrets.json",
    "/.aws/credentials",
    "/xmlrpc.php",
    "/shell.php",
    "/cmd.php",
    "/c99.php",
    "/r57.php",
    "/backdoor.php",
    "/cpanel/",
    "/plesk/",
    "/webmail/",
    "/manager/",
    "/jmx-console/",
    "/actuator/",
    "/actuator/env",
    "/actuator/health",
    "/metrics",
    "/prometheus/",
    "/status/",
    "/.svn/wc.db",
    "/.hg/",
    "/WEB-INF/web.xml",
    "/META-INF/",
]

# Paths that, if found accessible, are security-critical
CRITICAL_PATHS = {
    "/.env", "/.git/config", "/.git/HEAD", "/.htpasswd", "/backup.sql",
    "/database.sql", "/dump.sql", "/credentials.json", "/secrets.json",
    "/.aws/credentials", "/wp-config.php.bak", "/config.php.bak",
    "/.env.backup", "/.env.local", "/.env.production", "/shell.php",
    "/cmd.php", "/c99.php", "/r57.php", "/backdoor.php", "/.ssh/",
    "/.bash_history", "/WEB-INF/web.xml",
}
HIGH_PATHS = {
    "/phpinfo.php", "/server-status", "/server-info", "/wp-config.php",
    "/debug/", "/console/", "/elmah.axd", "/actuator/", "/actuator/env",
    "/jmx-console/", "/manager/", "/xmlrpc.php", "/info.php",
    "/.svn/wc.db", "/.hg/", "/docker-compose.yml", "/Dockerfile",
    "/logs/", "/log/", "/error_log", "/access_log", "/debug.log",
}


def run_dirs(crawl_result: CrawlResult, target_url: str) -> list[dict]:
    """Test for exposed sensitive directories and files."""
    findings = []

    client = httpx.Client(
        timeout=5.0,
        follow_redirects=True,
        verify=False,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"},
    )

    try:
        for path in SENSITIVE_PATHS:
            url = urljoin(target_url, path)
            try:
                response = client.get(url)
            except (httpx.RequestError, httpx.HTTPStatusError):
                continue

            # Only flag 200 OK responses that have meaningful content
            if response.status_code == 200 and len(response.content) > 0:
                # Skip generic error pages (simple heuristic)
                text_lower = response.text[:500].lower()
                if "404" in text_lower and "not found" in text_lower:
                    continue

                if path in CRITICAL_PATHS:
                    severity = "critical"
                elif path in HIGH_PATHS:
                    severity = "high"
                else:
                    severity = "medium"

                # Lower severity for non-sensitive informational paths
                if path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt"):
                    severity = "info"
                    continue  # Skip purely informational findings

                snippet = response.text[:300].replace("\n", "\n  ")
                findings.append({
                    "tool": "dast_dirs",
                    "rule_id": f"exposed-path-{path.strip('/').replace('/', '-')}",
                    "file_path": url,
                    "line_start": None,
                    "line_end": None,
                    "code_snippet": f"GET {url} → {response.status_code}\nResponse preview:\n  {snippet}",
                    "severity": severity,
                    "title": f"Exposed sensitive path: {path}",
                    "description": f"The path {path} is accessible and returned HTTP {response.status_code}. "
                                   "This may expose sensitive configuration, backups, or administrative interfaces.",
                })
    finally:
        client.close()

    return findings
