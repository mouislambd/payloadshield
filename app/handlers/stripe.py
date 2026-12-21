"""Stripe webhook handler with Stripe's timestamped signature scheme."""

from __future__ import annotations

import hmac
import time
from collections.abc import Mapping

from app.config import settings
from app.handlers.base import BaseWebhookHandler, MaskFn, keep_last, redact

SIGNATURE_VERSION = "v1"


def parse_signature_header(header: str) -> tuple[str, str] | None:
    """Parse ``t=<unix seconds>,v1=<hex digest>`` into its two components."""
    parts = dict(
        part.split("=", 1) for part in header.split(",") if "=" in part
    )
    timestamp, digest = parts.get("t"), parts.get(SIGNATURE_VERSION)
    if not timestamp or not digest:
        return None
    return timestamp, digest


class StripeWebhookHandler(BaseWebhookHandler):
    """Verifies ``t=..,v1=..`` over ``"<t>.<raw body>"`` and masks card data.

    Unlike the other handlers, the signed message includes the timestamp, so
    this is the one place that overrides :meth:`verify_signature`. The digest
    itself still comes from the shared ``_hmac_hex`` helper.
    """

    source = "stripe"
    secret_default = settings.stripe_webhook_secret
    mask_rules: Mapping[str, MaskFn] = {
        "number": keep_last,
        "card": keep_last,
        "cvc": redact,
    }
    replay_fields = ("id", "type")
    replay_paths = {
        "object_id": ("data", "object", "id"),
        "amount": ("data", "object", "amount"),
    }

    def verify_signature(self, raw_body: bytes, signature: str | None) -> bool:
        """Verify the timestamped HMAC digest in constant time."""
        if not signature:
            return False
        parsed = parse_signature_header(signature)
        if parsed is None:
            return False
        timestamp, digest = parsed
        if not timestamp.isdigit():
            return False
        tolerance = settings.stripe_signature_tolerance_seconds
        if tolerance > 0 and abs(time.time() - int(timestamp)) > tolerance:
            return False
        signed_message = f"{timestamp}.".encode("utf-8") + raw_body
        return hmac.compare_digest(self._hmac_hex(signed_message), digest)
