"""Dispatch notifications to Slack, Discord, and Email."""

import logging

import httpx
from django.conf import settings
from django.core.mail import send_mail

logger = logging.getLogger(__name__)

TIMEOUT = 10


def send_slack_notification(webhook_url: str, data: dict):
    """Post a Slack Block Kit message."""
    score_emoji = ":arrow_down:" if data["score_delta"] < 0 else ":arrow_up:" if data["score_delta"] > 0 else ":left_right_arrow:"

    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"SecureScan — {data['repo_full_name']}"},
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Security Score:* {data['current_score']:.0f}/100 ({data['score_delta']:+.1f} {score_emoji})"},
                {"type": "mrkdwn", "text": f"*New Findings:* {data['new_findings_count']}"},
                {"type": "mrkdwn", "text": f"*Fixed:* {data['fixed_findings_count']}"},
                {"type": "mrkdwn", "text": f"*New Critical:* {data['new_critical_count']} | *New High:* {data['new_high_count']}"},
            ],
        },
    ]

    if data.get("scan_url"):
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"<{data['scan_url']}|View Scan Details>"},
        })

    payload = {"blocks": blocks}
    resp = httpx.post(webhook_url, json=payload, timeout=TIMEOUT)
    resp.raise_for_status()
    logger.info("Slack notification sent to %s", webhook_url[:40])


def send_discord_notification(webhook_url: str, data: dict):
    """Post a Discord embed message."""
    color = 0xE74C3C if data["new_critical_count"] > 0 else 0xF39C12 if data["new_high_count"] > 0 else 0x2ECC71

    embed = {
        "title": f"SecureScan — {data['repo_full_name']}",
        "color": color,
        "fields": [
            {"name": "Security Score", "value": f"{data['current_score']:.0f}/100 ({data['score_delta']:+.1f})", "inline": True},
            {"name": "New Findings", "value": str(data["new_findings_count"]), "inline": True},
            {"name": "Fixed", "value": str(data["fixed_findings_count"]), "inline": True},
            {"name": "New Critical", "value": str(data["new_critical_count"]), "inline": True},
            {"name": "New High", "value": str(data["new_high_count"]), "inline": True},
        ],
    }

    if data.get("scan_url"):
        embed["url"] = data["scan_url"]

    payload = {"embeds": [embed]}
    resp = httpx.post(webhook_url, json=payload, timeout=TIMEOUT)
    resp.raise_for_status()
    logger.info("Discord notification sent to %s", webhook_url[:40])


def send_email_notification(recipient: str, data: dict):
    """Send an HTML email notification."""
    subject = f"[SecureScan] {data['repo_full_name']} — Score {data['current_score']:.0f}/100 ({data['score_delta']:+.1f})"

    body = f"""SecureScan Continuous Monitoring Report
========================================

Repository: {data['repo_full_name']}
Security Score: {data['current_score']:.0f}/100 (delta: {data['score_delta']:+.1f})
New Findings: {data['new_findings_count']}
Fixed Findings: {data['fixed_findings_count']}
New Critical: {data['new_critical_count']}
New High: {data['new_high_count']}
"""

    if data.get("scan_url"):
        body += f"\nView details: {data['scan_url']}\n"

    html = f"""
<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 600px; margin: 0 auto;">
  <h2 style="color: #1a1a2e;">SecureScan — {data['repo_full_name']}</h2>
  <table style="width: 100%; border-collapse: collapse;">
    <tr><td style="padding: 8px; border-bottom: 1px solid #eee;"><strong>Security Score</strong></td>
        <td style="padding: 8px; border-bottom: 1px solid #eee;">{data['current_score']:.0f}/100 ({data['score_delta']:+.1f})</td></tr>
    <tr><td style="padding: 8px; border-bottom: 1px solid #eee;"><strong>New Findings</strong></td>
        <td style="padding: 8px; border-bottom: 1px solid #eee;">{data['new_findings_count']}</td></tr>
    <tr><td style="padding: 8px; border-bottom: 1px solid #eee;"><strong>Fixed</strong></td>
        <td style="padding: 8px; border-bottom: 1px solid #eee;">{data['fixed_findings_count']}</td></tr>
    <tr><td style="padding: 8px; border-bottom: 1px solid #eee;"><strong>New Critical</strong></td>
        <td style="padding: 8px; border-bottom: 1px solid #eee; color: #e74c3c;">{data['new_critical_count']}</td></tr>
    <tr><td style="padding: 8px;"><strong>New High</strong></td>
        <td style="padding: 8px; color: #f39c12;">{data['new_high_count']}</td></tr>
  </table>
  {"<p><a href='" + data['scan_url'] + "' style='color: #6c5ce7;'>View Scan Details</a></p>" if data.get('scan_url') else ""}
</div>
"""

    send_mail(
        subject=subject,
        message=body,
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[recipient],
        html_message=html,
        fail_silently=False,
    )
    logger.info("Email notification sent to %s", recipient)
