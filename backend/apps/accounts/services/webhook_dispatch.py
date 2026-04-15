"""Fire webhook notifications for scan events."""

import hashlib
import hmac
import json
import logging

import httpx

from apps.accounts.models import Webhook

logger = logging.getLogger(__name__)


def dispatch_event(user_id: int, event: str, payload: dict):
    """Send webhook to all matching subscriptions for a user+event."""
    hooks = Webhook.objects.filter(
        user_id=user_id, is_active=True, events__contains=[event],
    )
    for hook in hooks:
        _send(hook, event, payload)


def _send(hook: Webhook, event: str, payload: dict):
    body = json.dumps({"event": event, "data": payload}, default=str)
    signature = hmac.new(
        hook.secret.encode(), body.encode(), hashlib.sha256,
    ).hexdigest()

    try:
        resp = httpx.post(
            hook.url,
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-SecureScan-Event": event,
                "X-SecureScan-Signature": f"sha256={signature}",
            },
            timeout=10,
        )
        logger.info("Webhook %s → %s %s", hook.url, event, resp.status_code)
    except Exception as exc:
        logger.warning("Webhook %s failed: %s", hook.url, exc)
