"""Config file management for .securescan.yml."""

import os
from pathlib import Path

import yaml

CONFIG_FILE = ".securescan.yml"
CREDENTIALS_DIR = Path.home() / ".securescan"
CREDENTIALS_FILE = CREDENTIALS_DIR / "credentials.yml"

DEFAULT_CONFIG = {
    "version": 1,
    "project": {
        "name": "",
        "source_type": "git",
    },
    "scan": {
        "severity_threshold": "high",
        "fail_on": ["critical", "high"],
        "exclude_paths": [
            "node_modules/",
            "vendor/",
            ".git/",
            "dist/",
            "__pycache__/",
        ],
        "exclude_rules": [],
    },
    "hook": {
        "type": "pre-commit",
        "fail_on": ["critical", "high"],
        "timeout": 300,
    },
    "ci": {
        "output_format": "json",
        "fail_exit_code": 1,
    },
}


def find_config() -> Path | None:
    """Walk up from cwd to find .securescan.yml."""
    p = Path.cwd()
    while True:
        candidate = p / CONFIG_FILE
        if candidate.is_file():
            return candidate
        if p.parent == p:
            break
        p = p.parent
    return None


def load_config() -> dict:
    path = find_config()
    if path is None:
        return DEFAULT_CONFIG.copy()
    with open(path) as f:
        return yaml.safe_load(f) or DEFAULT_CONFIG.copy()


def write_config(path: Path, config: dict):
    with open(path, "w") as f:
        yaml.dump(config, f, default_flow_style=False, sort_keys=False)


def load_credentials() -> dict:
    if CREDENTIALS_FILE.is_file():
        with open(CREDENTIALS_FILE) as f:
            return yaml.safe_load(f) or {}
    return {}


def save_credentials(creds: dict):
    CREDENTIALS_DIR.mkdir(parents=True, exist_ok=True)
    CREDENTIALS_FILE.chmod(0o600) if CREDENTIALS_FILE.exists() else None
    with open(CREDENTIALS_FILE, "w") as f:
        yaml.dump(creds, f, default_flow_style=False)
    os.chmod(CREDENTIALS_FILE, 0o600)


def get_api_key() -> str:
    """Get API key from env or credentials file."""
    key = os.environ.get("SECURESCAN_API_KEY", "")
    if key:
        return key
    creds = load_credentials()
    return creds.get("api_key", "")


def get_server_url() -> str:
    """Get server URL from env or credentials file."""
    url = os.environ.get("SECURESCAN_URL", "")
    if url:
        return url
    creds = load_credentials()
    return creds.get("server_url", "https://securescan.example.com")
