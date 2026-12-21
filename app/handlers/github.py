"""GitHub webhook handler (declarative configuration only)."""

from __future__ import annotations

from app.config import settings
from app.handlers.base import BaseWebhookHandler, mask_email


class GitHubWebhookHandler(BaseWebhookHandler):
    """Verifies ``sha256=<HMAC-SHA256 hex>`` over the raw body."""

    source = "github"
    secret_default = settings.github_webhook_secret
    signature_prefix = "sha256="
    mask_rules = {"email": mask_email}
    replay_fields = ("action",)
    replay_paths = {"repository": ("repository", "full_name")}
