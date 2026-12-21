"""Application configuration.

All secrets and paths are read from environment variables. Safe development
defaults are provided so the service can be started without any setup; always
override these in staging/production.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    """Runtime settings loaded from the environment at import time."""

    github_webhook_secret: str = os.getenv(
        "GITHUB_WEBHOOK_SECRET", "dev-github-secret"
    )
    bkash_webhook_secret: str = os.getenv(
        "BKASH_WEBHOOK_SECRET", "dev-bkash-secret"
    )
    stripe_webhook_secret: str = os.getenv(
        "STRIPE_WEBHOOK_SECRET", "dev-stripe-secret"
    )
    stripe_signature_tolerance_seconds: int = int(
        os.getenv("PAYLOADSHIELD_STRIPE_TOLERANCE_SECONDS", "300")
    )
    db_path: str = os.getenv("PAYLOADSHIELD_DB_PATH", "payloadshield.db")
    environment: str = os.getenv("PAYLOADSHIELD_ENV", "development")
    log_level: str = os.getenv("PAYLOADSHIELD_LOG_LEVEL", "INFO").upper()


settings = Settings()
