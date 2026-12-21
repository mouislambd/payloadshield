"""bKash webhook handler (declarative configuration only)."""

from __future__ import annotations

from functools import partial

from app.config import settings
from app.handlers.base import BaseWebhookHandler, keep_last


class BkashWebhookHandler(BaseWebhookHandler):
    """Verifies a plain HMAC-SHA256 hex digest over the raw body."""

    source = "bkash"
    secret_default = settings.bkash_webhook_secret
    mask_rules = {
        "msisdn": partial(keep_last, digits=4),
        "phone": partial(keep_last, digits=4),
        "mobile": partial(keep_last, digits=4),
        "card": partial(keep_last, digits=4),
    }
    replay_fields = ("trx_id", "amount")
