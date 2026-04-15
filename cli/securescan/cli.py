"""SecureScan CLI — security scanning from your terminal."""

import json
import os
import subprocess
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .api import APIError, create_scan, get_findings, get_scan, wait_for_scan
from .config import (
    CONFIG_FILE,
    DEFAULT_CONFIG,
    find_config,
    get_api_key,
    get_server_url,
    load_config,
    load_credentials,
    save_credentials,
    write_config,
)

console = Console(stderr=True)

SEVERITY_COLORS = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}


@click.group()
@click.version_option(__version__, prog_name="securescan")
def main():
    """SecureScan — Code security from your terminal."""


# ─── auth ───────────────────────────────────────────────────────────────

@main.command()
@click.option("--key", prompt="API Key", help="Your SecureScan API key (sk_…)")
@click.option("--server", default="", help="Server URL (default: auto-detect)")
def auth(key, server):
    """Authenticate with your SecureScan instance."""
    if not key.startswith("sk_"):
        console.print("[red]Invalid API key. Keys start with sk_[/red]")
        sys.exit(1)

    creds = load_credentials()
    creds["api_key"] = key
    if server:
        creds["server_url"] = server
    save_credentials(creds)
    console.print(f"[green]Authenticated![/green] Key saved to ~/.securescan/credentials.yml")


# ─── init ───────────────────────────────────────────────────────────────

@main.command()
@click.option("--force", is_flag=True, help="Overwrite existing config")
def init(force):
    """Initialize a SecureScan config in the current project."""
    target = Path.cwd() / CONFIG_FILE

    if target.exists() and not force:
        console.print(f"[yellow]{CONFIG_FILE} already exists.[/yellow] Use --force to overwrite.")
        sys.exit(1)

    config = DEFAULT_CONFIG.copy()

    # Auto-detect project name from git or directory
    try:
        remote = subprocess.check_output(
            ["git", "remote", "get-url", "origin"], text=True, stderr=subprocess.DEVNULL,
        ).strip()
        config["project"]["name"] = remote.split("/")[-1].replace(".git", "")
        config["project"]["source_url"] = remote
    except Exception:
        config["project"]["name"] = Path.cwd().name

    write_config(target, config)
    console.print(f"[green]Created {CONFIG_FILE}[/green]")
    console.print(f"\nEdit it to customize exclusions and policies.")
    console.print(f"Then run: [bold]securescan scan[/bold]")


# ─── scan ───────────────────────────────────────────────────────────────

@main.command()
@click.option("--ci", "ci_mode", is_flag=True, help="CI mode: JSON output, exit code on failure")
@click.option("--url", default="", help="Git URL to scan (overrides config)")
@click.option("--wait/--no-wait", default=True, help="Wait for scan to complete")
@click.option("--timeout", default=600, help="Timeout in seconds (default: 600)")
@click.option("--json-output", "json_out", is_flag=True, help="Output raw JSON")
def scan(ci_mode, url, wait, timeout, json_out):
    """Launch a security scan."""
    config = load_config()

    source_url = url or config.get("project", {}).get("source_url", "")
    if not source_url:
        # Try to get from git remote
        try:
            source_url = subprocess.check_output(
                ["git", "remote", "get-url", "origin"], text=True, stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            pass

    if not source_url:
        console.print("[red]No source URL. Specify --url or run securescan init.[/red]")
        sys.exit(1)

    source_type = config.get("project", {}).get("source_type", "git")

    if not ci_mode and not json_out:
        console.print(f"[bold]Scanning:[/bold] {source_url}")

    try:
        result = create_scan(source_url, source_type)
    except APIError as e:
        if ci_mode or json_out:
            print(json.dumps({"error": e.detail, "status_code": e.status_code}))
        else:
            console.print(f"[red]Failed to create scan: {e.detail}[/red]")
        sys.exit(1)

    scan_id = result.get("id", "")
    if not ci_mode and not json_out:
        console.print(f"[dim]Scan ID: {scan_id}[/dim]")

    if not wait:
        if ci_mode or json_out:
            print(json.dumps({"scan_id": scan_id, "status": "pending"}))
        else:
            console.print(f"Scan started. Check status: [bold]securescan status {scan_id}[/bold]")
        return

    # Poll until done
    if not ci_mode and not json_out:
        with console.status("[bold green]Scanning…[/bold green]") as spinner:
            scan_data = wait_for_scan(scan_id, timeout=timeout)
    else:
        scan_data = wait_for_scan(scan_id, timeout=timeout)

    status = scan_data.get("status", "")

    if status == "failed":
        error = scan_data.get("error_message", "Unknown error")
        if ci_mode or json_out:
            print(json.dumps({"scan_id": scan_id, "status": "failed", "error": error}))
        else:
            console.print(f"[red]Scan failed: {error}[/red]")
        sys.exit(1)

    # Fetch findings
    findings_data = get_findings(scan_id)
    findings = findings_data.get("results", [])

    if ci_mode or json_out:
        output = {
            "scan_id": scan_id,
            "status": status,
            "security_score": scan_data.get("security_score"),
            "total_findings": scan_data.get("total_findings", 0),
            "critical": scan_data.get("critical_count", 0),
            "high": scan_data.get("high_count", 0),
            "medium": scan_data.get("medium_count", 0),
            "low": scan_data.get("low_count", 0),
            "findings": [
                {
                    "severity": f.get("severity"),
                    "title": f.get("title"),
                    "file": f.get("file_path"),
                    "line": f.get("line_start"),
                    "owasp": f.get("owasp_category"),
                    "tool": f.get("tool"),
                }
                for f in findings
            ],
        }
        print(json.dumps(output, indent=2))

        # Exit code based on policy
        fail_on = config.get("scan", {}).get("fail_on", ["critical", "high"])
        should_fail = any(
            f.get("severity") in fail_on for f in findings
        )
        if should_fail:
            sys.exit(config.get("ci", {}).get("fail_exit_code", 1))
        return

    # Pretty output
    score = scan_data.get("security_score")
    score_color = "green" if score and score >= 80 else "yellow" if score and score >= 50 else "red"
    console.print()
    console.print(f"[bold]Security Score: [{score_color}]{score:.0f}/100[/{score_color}][/bold]")
    console.print(
        f"  Findings: {scan_data.get('total_findings', 0)} total — "
        f"[bold red]{scan_data.get('critical_count', 0)} critical[/bold red], "
        f"[red]{scan_data.get('high_count', 0)} high[/red], "
        f"[yellow]{scan_data.get('medium_count', 0)} medium[/yellow], "
        f"[cyan]{scan_data.get('low_count', 0)} low[/cyan]"
    )

    if findings:
        console.print()
        table = Table(title="Findings", show_lines=False)
        table.add_column("Severity", style="bold", width=10)
        table.add_column("Title", min_width=30)
        table.add_column("File", style="dim")
        table.add_column("OWASP", width=5)

        for f in findings[:30]:
            sev = f.get("severity", "info")
            table.add_row(
                f"[{SEVERITY_COLORS.get(sev, 'dim')}]{sev.upper()}[/{SEVERITY_COLORS.get(sev, 'dim')}]",
                f.get("title", ""),
                f"{f.get('file_path', '')}:{f.get('line_start', '')}",
                f.get("owasp_category", ""),
            )

        console.print(table)
        if len(findings) > 30:
            console.print(f"[dim]… and {len(findings) - 30} more findings[/dim]")


# ─── status ─────────────────────────────────────────────────────────────

@main.command()
@click.argument("scan_id")
@click.option("--json-output", "json_out", is_flag=True, help="Output raw JSON")
def status(scan_id, json_out):
    """Check the status of a scan."""
    try:
        data = get_scan(scan_id)
    except APIError as e:
        console.print(f"[red]{e.detail}[/red]")
        sys.exit(1)

    if json_out:
        print(json.dumps(data, indent=2, default=str))
        return

    s = data.get("status", "?")
    color = "green" if s == "completed" else "red" if s == "failed" else "yellow"
    console.print(f"Status: [{color}]{s}[/{color}]")
    if s == "completed":
        console.print(f"Score: {data.get('security_score', '?')}/100")
        console.print(f"Findings: {data.get('total_findings', 0)}")
    elif s == "failed":
        console.print(f"Error: {data.get('error_message', '')}")


# ─── results ────────────────────────────────────────────────────────────

@main.command()
@click.argument("scan_id")
@click.option("--severity", default="", help="Filter by severity (critical,high,medium,low)")
@click.option("--json-output", "json_out", is_flag=True, help="Output raw JSON")
def results(scan_id, severity, json_out):
    """Show findings for a completed scan."""
    try:
        data = get_findings(scan_id, severity=severity)
    except APIError as e:
        console.print(f"[red]{e.detail}[/red]")
        sys.exit(1)

    findings = data.get("results", [])

    if json_out:
        print(json.dumps(findings, indent=2, default=str))
        return

    if not findings:
        console.print("[green]No findings![/green]")
        return

    table = Table(show_lines=False)
    table.add_column("Severity", width=10)
    table.add_column("Title", min_width=30)
    table.add_column("File")
    table.add_column("OWASP", width=5)
    table.add_column("Tool", width=12)

    for f in findings:
        sev = f.get("severity", "info")
        table.add_row(
            f"[{SEVERITY_COLORS.get(sev, 'dim')}]{sev.upper()}[/{SEVERITY_COLORS.get(sev, 'dim')}]",
            f.get("title", ""),
            f"{f.get('file_path', '')}:{f.get('line_start', '')}",
            f.get("owasp_category", ""),
            f.get("tool", ""),
        )
    console.print(table)


# ─── hook ──────────────────────────────────────────────────────────────

HOOK_SCRIPT_TEMPLATE = """\
#!/usr/bin/env sh
# SecureScan {hook_type} hook — auto-generated, do not edit
# To uninstall: securescan hook uninstall
securescan hook run
exit $?
"""


def _git_hooks_dir() -> Path:
    """Find the .git/hooks directory from cwd."""
    try:
        git_dir = subprocess.check_output(
            ["git", "rev-parse", "--git-dir"], text=True, stderr=subprocess.DEVNULL,
        ).strip()
        return Path(git_dir) / "hooks"
    except Exception:
        return Path.cwd() / ".git" / "hooks"


def _hook_path(hook_type: str) -> Path:
    return _git_hooks_dir() / hook_type


@main.group()
def hook():
    """Manage git hooks for pre-commit scanning."""


@hook.command("install")
@click.option(
    "--type", "hook_type", default="",
    help="Hook type: pre-commit or pre-push (default: from config)",
)
@click.option("--force", is_flag=True, help="Overwrite existing hook")
def hook_install(hook_type, force):
    """Install a git hook that scans code before commit/push."""
    config = load_config()
    hook_type = hook_type or config.get("hook", {}).get("type", "pre-commit")

    if hook_type not in ("pre-commit", "pre-push"):
        console.print(f"[red]Invalid hook type: {hook_type}. Use pre-commit or pre-push.[/red]")
        sys.exit(1)

    # Ensure we're in a git repo
    hooks_dir = _git_hooks_dir()
    if not hooks_dir.parent.exists():
        console.print("[red]Not a git repository. Run this from a git project root.[/red]")
        sys.exit(1)

    target = _hook_path(hook_type)

    if target.exists() and not force:
        # Check if it's our hook
        content = target.read_text()
        if "SecureScan" in content:
            console.print(f"[yellow]SecureScan {hook_type} hook already installed.[/yellow]")
            return
        console.print(
            f"[yellow]A {hook_type} hook already exists.[/yellow]\n"
            f"Use --force to overwrite, or manually add "
            f"[bold]securescan hook run[/bold] to your existing hook."
        )
        sys.exit(1)

    hooks_dir.mkdir(parents=True, exist_ok=True)
    target.write_text(HOOK_SCRIPT_TEMPLATE.format(hook_type=hook_type))
    os.chmod(target, 0o755)

    console.print(f"[green]✓ {hook_type} hook installed![/green]")
    console.print(f"  Commits will be scanned automatically.")
    console.print(f"  Skip with: [dim]git commit --no-verify[/dim]")


@hook.command("uninstall")
@click.option("--type", "hook_type", default="", help="Hook type to remove")
def hook_uninstall(hook_type):
    """Remove the SecureScan git hook."""
    config = load_config()
    hook_type = hook_type or config.get("hook", {}).get("type", "pre-commit")

    target = _hook_path(hook_type)

    if not target.exists():
        console.print(f"[yellow]No {hook_type} hook found.[/yellow]")
        return

    content = target.read_text()
    if "SecureScan" not in content:
        console.print(f"[yellow]The {hook_type} hook was not installed by SecureScan.[/yellow]")
        sys.exit(1)

    target.unlink()
    console.print(f"[green]✓ {hook_type} hook removed.[/green]")


@hook.command("status")
def hook_status():
    """Check if SecureScan git hooks are installed."""
    for ht in ("pre-commit", "pre-push"):
        target = _hook_path(ht)
        if target.exists() and "SecureScan" in target.read_text():
            console.print(f"  [green]●[/green] {ht} — installed")
        else:
            console.print(f"  [dim]○[/dim] {ht} — not installed")


@hook.command("run")
@click.option("--json-output", "json_out", is_flag=True, help="Output raw JSON")
def hook_run(json_out):
    """Run the pre-commit scan (called by the git hook)."""
    config = load_config()
    hook_cfg = config.get("hook", {})
    fail_on = hook_cfg.get("fail_on", config.get("scan", {}).get("fail_on", ["critical", "high"]))
    timeout = hook_cfg.get("timeout", 300)
    exclude_paths = config.get("scan", {}).get("exclude_paths", [])

    # Get staged files
    try:
        staged = subprocess.check_output(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            text=True, stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        console.print("[red]Failed to get staged files. Are you in a git repo?[/red]")
        sys.exit(1)

    if not staged:
        if not json_out:
            console.print("[dim]No staged files — skipping scan.[/dim]")
        return

    staged_files = staged.splitlines()

    # Filter excluded paths
    filtered = []
    for f in staged_files:
        skip = False
        for ex in exclude_paths:
            if f.startswith(ex) or f"/{ex}" in f:
                skip = True
                break
        if not skip:
            filtered.append(f)

    if not filtered:
        if not json_out:
            console.print("[dim]All staged files excluded — skipping scan.[/dim]")
        return

    if not json_out:
        console.print(f"\n[bold]🔍 SecureScan pre-commit scan[/bold]")
        console.print(f"[dim]   {len(filtered)} file(s) to scan[/dim]\n")

    # Get source URL for the scan
    source_url = config.get("project", {}).get("source_url", "")
    if not source_url:
        try:
            source_url = subprocess.check_output(
                ["git", "remote", "get-url", "origin"], text=True, stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            pass

    if not source_url:
        console.print("[red]No source URL configured. Run securescan init first.[/red]")
        sys.exit(1)

    source_type = config.get("project", {}).get("source_type", "git")

    # Launch scan via API
    try:
        result = create_scan(source_url, source_type)
    except APIError as e:
        if json_out:
            print(json.dumps({"error": e.detail, "status_code": e.status_code}))
        else:
            console.print(f"[red]Scan failed: {e.detail}[/red]")
        sys.exit(1)

    scan_id = result.get("id", "")

    # Wait for completion
    if not json_out:
        with console.status("[bold green]Scanning…[/bold green]") as _:
            scan_data = wait_for_scan(scan_id, timeout=timeout)
    else:
        scan_data = wait_for_scan(scan_id, timeout=timeout)

    status = scan_data.get("status", "")

    if status == "failed":
        error = scan_data.get("error_message", "Unknown error")
        if json_out:
            print(json.dumps({"scan_id": scan_id, "status": "failed", "error": error}))
        else:
            console.print(f"[red]Scan failed: {error}[/red]")
        sys.exit(1)

    # Fetch findings
    findings_data = get_findings(scan_id)
    findings = findings_data.get("results", [])

    # Filter findings to staged files only
    staged_set = set(filtered)
    relevant = [f for f in findings if f.get("file_path", "") in staged_set]

    # Check if any findings exceed the threshold
    blocking = [f for f in relevant if f.get("severity") in fail_on]

    if json_out:
        output = {
            "scan_id": scan_id,
            "staged_files": len(filtered),
            "total_findings": len(relevant),
            "blocking_findings": len(blocking),
            "findings": [
                {
                    "severity": f.get("severity"),
                    "title": f.get("title"),
                    "file": f.get("file_path"),
                    "line": f.get("line_start"),
                }
                for f in relevant
            ],
        }
        print(json.dumps(output, indent=2))
        if blocking:
            sys.exit(1)
        return

    if not relevant:
        console.print("[green]✓ No issues found — commit allowed.[/green]\n")
        return

    # Display findings
    score = scan_data.get("security_score")
    table = Table(show_lines=False, title="Issues in staged files")
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Title", min_width=30)
    table.add_column("File", style="dim")

    for f in relevant:
        sev = f.get("severity", "info")
        table.add_row(
            f"[{SEVERITY_COLORS.get(sev, 'dim')}]{sev.upper()}[/{SEVERITY_COLORS.get(sev, 'dim')}]",
            f.get("title", ""),
            f"{f.get('file_path', '')}:{f.get('line_start', '')}",
        )

    console.print(table)

    if blocking:
        console.print(
            f"\n[bold red]✗ {len(blocking)} blocking issue(s) found — commit aborted.[/bold red]"
        )
        console.print(f"[dim]  Fix the issues above or skip with: git commit --no-verify[/dim]\n")
        sys.exit(1)
    else:
        console.print(
            f"\n[yellow]⚠ {len(relevant)} non-blocking issue(s) found — commit allowed.[/yellow]\n"
        )


if __name__ == "__main__":
    main()
