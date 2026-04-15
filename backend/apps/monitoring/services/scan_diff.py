"""Compare two scans to detect new/fixed findings and score changes."""

import logging

from apps.scanner.models import Finding

logger = logging.getLogger(__name__)


def compare_scans(previous_scan, current_scan) -> dict:
    """Return a diff summary between two scans.

    Findings are fingerprinted by (tool, rule_id, file_path) to tolerate
    line-number shifts between commits.
    """
    def _fingerprints(scan):
        qs = Finding.objects.filter(scan=scan).exclude(status="false_positive")
        fps = {}
        for f in qs.values("tool", "rule_id", "file_path", "severity"):
            key = (f["tool"], f["rule_id"], f["file_path"])
            fps[key] = f["severity"]
        return fps

    prev_fps = _fingerprints(previous_scan) if previous_scan else {}
    curr_fps = _fingerprints(current_scan)

    new_keys = set(curr_fps) - set(prev_fps)
    fixed_keys = set(prev_fps) - set(curr_fps)

    new_critical = sum(1 for k in new_keys if curr_fps[k] == "critical")
    new_high = sum(1 for k in new_keys if curr_fps[k] == "high")

    prev_score = previous_scan.security_score if previous_scan and previous_scan.security_score is not None else 100.0
    curr_score = current_scan.security_score if current_scan.security_score is not None else 100.0
    score_delta = curr_score - prev_score

    return {
        "score_delta": score_delta,
        "new_findings_count": len(new_keys),
        "fixed_findings_count": len(fixed_keys),
        "new_critical_count": new_critical,
        "new_high_count": new_high,
        "previous_score": prev_score,
        "current_score": curr_score,
    }
