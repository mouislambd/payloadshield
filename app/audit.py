"""Structured JSON logging and the request/event audit trail vocabulary.

Only hashed correlation identifiers, source names and fixed outcome codes are
emitted to logs. Payloads, signatures, secrets and stack traces are never passed
to :func:`log_audit`.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from app.config import settings
from app.security.redactor import hash_identifier, redact_payload

LOGGER_NAME = "payloadshield"
LOG_FIELDS = (
    "request_id",
    "source",
    "event_id",
    "status",
    "detail",
    "duration_ms",
    "path",
    "method",
)


class AuditAction(StrEnum):
    """Fixed, non-sensitive audit action codes."""

    REQUEST_COMPLETED = "request.completed"
    SIGNATURE_INVALID = "webhook.signature_invalid"
    SIGNATURE_VERIFIED = "webhook.signature_verified"
    JSON_INVALID = "webhook.json_invalid"
    PAYMENT_INVALID = "webhook.payment_invalid"
    EVENT_STORED = "webhook.event_stored"
    DUPLICATE_IGNORED = "webhook.duplicate_ignored"
    EVENT_FETCHED = "webhook.event_fetched"
    EVENT_NOT_FOUND = "webhook.event_not_found"
    REPLAY_BUILT = "webhook.replay_built"
    UNSUPPORTED_SOURCE = "webhook.unsupported_source"
    RATE_LIMITED = "webhook.rate_limited"
    TIMESTAMP_STALE = "webhook.timestamp_stale"


class AuditStatus(StrEnum):
    """Fixed audit outcome codes."""

    SUCCESS = "success"
    REJECTED = "rejected"
    DUPLICATE = "duplicate"
    NOT_FOUND = "not_found"


class JsonFormatter(logging.Formatter):
    """Render each record as a single JSON object with a fixed field set."""

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(
                record.created, timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        for field in LOG_FIELDS:
            value = getattr(record, field, None)
            if value is not None:
                entry[field] = value
        return json.dumps(entry, separators=(",", ":"))


_configured_logger: logging.Logger | None = None


def configure_logging(level: str | None = None) -> logging.Logger:
    """Configure the JSON logger once and return it."""
    global _configured_logger
    if _configured_logger is not None:
        return _configured_logger
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(
        getattr(logging, (level or settings.log_level).upper(), logging.INFO)
    )
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)
    _configured_logger = logger
    return logger


logger = configure_logging()


def log_audit(action: AuditAction, **fields: Any) -> None:
    """Emit a structured log line with hashed identifiers and redacted details."""
    safe_fields = {
        key: value for key, value in fields.items() if key in LOG_FIELDS
    }
    for key in ("request_id", "event_id"):
        if safe_fields.get(key) is not None:
            safe_fields[key] = hash_identifier(safe_fields[key])
    if safe_fields.get("detail") is not None:
        safe_fields["detail"] = redact_payload(safe_fields["detail"])
    logger.info(action.value, extra=safe_fields)


def status_for_http(status_code: int) -> AuditStatus:
    """Map an HTTP status code onto an audit outcome."""
    if status_code == 404:
        return AuditStatus.NOT_FOUND
    if status_code >= 400:
        return AuditStatus.REJECTED
    return AuditStatus.SUCCESS
