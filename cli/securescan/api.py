"""HTTP client for SecureScan API."""

import sys
import time

import httpx

from .config import get_api_key, get_server_url


class APIError(Exception):
    def __init__(self, status_code: int, detail: str):
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"HTTP {status_code}: {detail}")


def _client() -> httpx.Client:
    api_key = get_api_key()
    if not api_key:
        print("Error: No API key configured.")
        print("Run: securescan auth --key <your-api-key>")
        print("Or set: export SECURESCAN_API_KEY=sk_...")
        sys.exit(1)

    return httpx.Client(
        base_url=get_server_url(),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        timeout=30,
    )


def _check(resp: httpx.Response) -> dict:
    if resp.status_code >= 400:
        try:
            detail = resp.json().get("detail") or resp.json().get("error") or resp.text
        except Exception:
            detail = resp.text
        raise APIError(resp.status_code, detail)
    return resp.json()


def create_scan(source_url: str, source_type: str = "git") -> dict:
    with _client() as c:
        resp = c.post("/api/scanner/scans/", json={
            "source_url": source_url,
            "source_type": source_type,
        })
        return _check(resp)


def get_scan(scan_id: str) -> dict:
    with _client() as c:
        resp = c.get(f"/api/scanner/scans/{scan_id}/")
        return _check(resp)


def get_findings(scan_id: str, severity: str = "") -> dict:
    with _client() as c:
        params = {"page_size": 200}
        if severity:
            params["severity"] = severity
        resp = c.get(f"/api/scanner/scans/{scan_id}/findings/", params=params)
        return _check(resp)


def wait_for_scan(scan_id: str, poll_interval: int = 5, timeout: int = 600) -> dict:
    """Poll until scan completes or fails."""
    start = time.time()
    while time.time() - start < timeout:
        scan = get_scan(scan_id)
        status = scan.get("status", "")
        if status in ("completed", "failed"):
            return scan
        time.sleep(poll_interval)
    raise TimeoutError(f"Scan {scan_id} did not finish within {timeout}s")
