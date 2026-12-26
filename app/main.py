"""PayloadShield FastAPI application with structured audit logging."""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from typing import Any, NoReturn
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException, Request

from app.audit import (
    AuditAction,
    AuditStatus,
    log_audit,
    status_for_http,
)
from app.handlers.base import BaseWebhookHandler
from app.handlers.factory import UnsupportedSourceError, WebhookHandlerFactory
from app.models import (
    HealthResponse,
    ReplayResponse,
    StoredEvent,
    WebhookEventResult,
)
from app.security.guards import SecurityGuard
from app.security.locks import DedupLock, build_dedup_lock
from app.security.middleware import SecurityMiddleware
from app.security.redactor import redact_payload
from app.storage import EventStore

MAX_BODY_BYTES = 1024 * 1024

PAYMENT_SOURCES = frozenset({"bkash", "nagad"})

app = FastAPI(
    title="PayloadShield",
    description="Dynamic webhook verifier, PII sanitizer and replay engine.",
    version="1.0.0",
)

# SecurityMiddleware owns request-id assignment/forwarding, the raw-body
# size cap (413), strict response security headers, and redacted 500s.
# It is added before the ``audit_request`` middleware below, so the audit
# middleware (registered later) wraps it and still records the final
# outcome of 413/500 responses it produces. Either way it runs before
# every route handler, preserving the ingestion pipeline order.
app.add_middleware(SecurityMiddleware, max_body_bytes=MAX_BODY_BYTES)

store = EventStore()
guard = SecurityGuard()


def _dedup_lock() -> DedupLock:
    """Resolve the configured dedup lock against the active store."""
    return build_dedup_lock(store)


def redact_for_audit(value: Any) -> Any:
    """Pass a payload or error through ``redact_payload()``."""
    return redact_payload(value)


def redact_detail(detail: Any) -> str | None:
    """Redact a payload/error and render it as a safe detail string."""
    if detail is None:
        return None
    redacted = redact_for_audit(detail)
    if isinstance(redacted, str):
        return redacted
    return json.dumps(redacted, default=str)


def _http_error(status_code: int, detail: Any) -> NoReturn:
    """Raise an HTTP error whose detail has passed through redaction."""
    redacted = redact_detail(detail)
    raise HTTPException(
        status_code=status_code,
        detail=redacted if redacted is not None else "",
    )


def _audit(
    action: AuditAction,
    status: AuditStatus,
    *,
    request_id: str = "",
    source: str | None = None,
    event_id: str | None = None,
    detail: Any = None,
    duration_ms: float | None = None,
    method: str | None = None,
) -> None:
    """Persist an audit row and emit the same event as structured JSON.

    Any payload/error passed as ``detail`` goes through ``redact_payload()``
    first, so audit rows and log extras never contain raw PII or secrets.
    """
    safe_detail = redact_detail(detail)
    store.record_audit(
        request_id=request_id,
        action=action.value,
        status=status.value,
        source=source,
        event_id=event_id,
        detail=safe_detail,
    )
    log_audit(
        action,
        request_id=request_id,
        source=source,
        event_id=event_id,
        status=status.value,
        detail=safe_detail,
        duration_ms=duration_ms,
        method=method,
    )


@app.middleware("http")
async def audit_request(request: Request, call_next):
    """Record every request's final outcome.

    The correlation id is assigned/forwarded and exposed as a response
    header by ``SecurityMiddleware`` (see above); it is only read back
    from request state here for the audit row, after downstream ran.
    """
    started = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        request_id = getattr(request.state, "request_id", "") or request.headers.get(
            "x-request-id", ""
        )
        _audit(
            AuditAction.REQUEST_COMPLETED,
            status_for_http(status_code),
            request_id=request_id,
            source=request.path_params.get("source"),
            event_id=getattr(request.state, "event_id", None)
            or request.path_params.get("event_id"),
            detail=f"http {status_code}",
            duration_ms=round((time.perf_counter() - started) * 1000, 2),
            method=request.method,
        )


def _handler_for(source: str, request_id: str = "") -> BaseWebhookHandler:
    try:
        return WebhookHandlerFactory.create(source)
    except UnsupportedSourceError as exc:
        _audit(
            AuditAction.UNSUPPORTED_SOURCE,
            AuditStatus.NOT_FOUND,
            request_id=request_id,
            source=source,
            detail="no registered handler",
        )
        _http_error(404, str(exc))


def _extract_event_timestamp(request: Request, signature: str | None) -> int | None:
    """Return the event timestamp, if the protocol carries one."""
    from app.handlers.stripe import parse_signature_header

    header_value = request.headers.get("x-timestamp")
    if header_value is not None:
        try:
            return int(header_value)
        except ValueError:
            return None
    if signature:
        parsed = parse_signature_header(signature)
        if parsed is not None and parsed[0].isdigit():
            return int(parsed[0])
    return None


def _validate_payment_payload(
    payload: dict,
    *,
    request_id: str,
    source: str,
    event_id: str,
) -> str:
    """Validate a bkash/nagad style payload and return its transaction id."""
    trx_id = payload.get("trx_id")
    if not isinstance(trx_id, str) or not trx_id.strip():
        _audit(
            AuditAction.PAYMENT_INVALID,
            AuditStatus.REJECTED,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="invalid payment payload: missing trx_id",
        )
        _http_error(400, "Invalid payment payload: missing trx_id")
    amount = payload.get("amount")
    if (
        isinstance(amount, bool)
        or not isinstance(amount, (int, float))
        or not amount > 0
    ):
        _audit(
            AuditAction.PAYMENT_INVALID,
            AuditStatus.REJECTED,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="invalid payment payload: amount must be a positive number",
        )
        _http_error(
            400, "Invalid payment payload: amount must be a positive number"
        )
    return trx_id


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok", service="PayloadShield")


@app.post("/webhooks/{source}", response_model=WebhookEventResult)
async def receive_webhook(
    source: str,
    request: Request,
    x_signature: str | None = Header(default=None, alias="X-Signature"),
    x_event_id: str | None = Header(default=None, alias="X-Event-Id"),
) -> WebhookEventResult:
    request_id: str = getattr(request.state, "request_id", uuid4().hex)

    # 1. max body size (413) is enforced by SecurityMiddleware before
    #    this handler runs; the buffered raw body is replayed verbatim.
    raw_body = await request.body()

    # 2. rate limit check (429)
    if guard.is_rate_limited(source):
        _audit(
            AuditAction.RATE_LIMITED,
            AuditStatus.REJECTED,
            request_id=request_id,
            source=source,
            detail="rate limit exceeded",
        )
        _http_error(429, "Rate limit exceeded")

    # Handler instantiation is delegated to the Factory Method registry.
    handler = _handler_for(source, request_id)

    event_id = x_event_id or hashlib.sha256(raw_body).hexdigest()
    request.state.event_id = event_id

    # 3. timing-safe signature check
    if not handler.verify_signature(raw_body, x_signature):
        guard.record_failure(source)
        _audit(
            AuditAction.SIGNATURE_INVALID,
            AuditStatus.REJECTED,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="signature mismatch",
        )
        _http_error(401, "Invalid signature")
    _audit(
        AuditAction.SIGNATURE_VERIFIED,
        AuditStatus.SUCCESS,
        request_id=request_id,
        source=source,
        event_id=event_id,
        detail="hmac verified",
    )

    # 4. timestamp replay check
    timestamp = _extract_event_timestamp(request, x_signature)
    if timestamp is not None and not guard.verify_timestamp(timestamp):
        _audit(
            AuditAction.TIMESTAMP_STALE,
            AuditStatus.REJECTED,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="stale timestamp",
        )
        _http_error(401, "Stale timestamp")

    # 5. atomic idempotency / replay-nonce check on (source, event_id)
    if store.get_event(event_id, source) is not None or _dedup_lock().is_replay(
        source, event_id, guard.max_age_seconds
    ):
        _audit(
            AuditAction.DUPLICATE_IGNORED,
            AuditStatus.DUPLICATE,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="duplicate event id or replay nonce ignored",
        )
        return WebhookEventResult(
            event_id=event_id,
            source=source,
            status="duplicate_ignored",
            message="Duplicate event ignored",
        )

    try:
        payload = json.loads(raw_body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        _audit(
            AuditAction.JSON_INVALID,
            AuditStatus.REJECTED,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="malformed json",
        )
        _http_error(400, "Invalid JSON payload")
    if not isinstance(payload, dict):
        _audit(
            AuditAction.JSON_INVALID,
            AuditStatus.REJECTED,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail=redact_for_audit(payload),
        )
        _http_error(400, "Payload must be a JSON object")

    # 6. payment callback validation for bkash/nagad style payloads
    trx_id: str | None = None
    if source in PAYMENT_SOURCES:
        trx_id = _validate_payment_payload(
            payload,
            request_id=request_id,
            source=source,
            event_id=event_id,
        )

    # 7. handler dispatch: sanitize via the polymorphic handler, then persist
    sanitized = handler.sanitize(payload)
    lock = _dedup_lock()
    if not lock.acquire_event(source, event_id, guard.max_age_seconds):
        _audit(
            AuditAction.DUPLICATE_IGNORED,
            AuditStatus.DUPLICATE,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="duplicate event id or replay nonce ignored",
        )
        return WebhookEventResult(
            event_id=event_id,
            source=source,
            status="duplicate_ignored",
            message="Duplicate event ignored",
        )
    if trx_id is not None:
        if not lock.acquire_transaction(trx_id, source, event_id):
            lock.release_event(source, event_id)
            _audit(
                AuditAction.DUPLICATE_IGNORED,
                AuditStatus.DUPLICATE,
                request_id=request_id,
                source=source,
                event_id=event_id,
                detail="duplicate transaction ignored",
            )
            return WebhookEventResult(
                event_id=event_id,
                source=source,
                status="duplicate_ignored",
                message="Duplicate transaction ignored",
            )
    inserted = store.save_event(event_id, source, "processed", sanitized)
    if not inserted:
        lock.release_event(source, event_id)
        if trx_id is not None:
            lock.release_transaction(trx_id)
    if inserted:
        _audit(
            AuditAction.EVENT_STORED,
            AuditStatus.SUCCESS,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="event persisted",
        )
    else:
        _audit(
            AuditAction.DUPLICATE_IGNORED,
            AuditStatus.DUPLICATE,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="duplicate event id ignored",
        )

    return WebhookEventResult(
        event_id=event_id,
        source=source,
        status="processed" if inserted else "duplicate_ignored",
        message="Event persisted" if inserted else "Duplicate event ignored",
    )


@app.get("/webhooks/{source}/{event_id}", response_model=StoredEvent)
def get_event(source: str, event_id: str, request: Request) -> StoredEvent:
    request_id: str = getattr(request.state, "request_id", uuid4().hex)
    _handler_for(source, request_id)
    record = store.get_event(event_id, source)
    if record is None:
        _audit(
            AuditAction.EVENT_NOT_FOUND,
            AuditStatus.NOT_FOUND,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="event not found",
        )
        _http_error(404, "Event not found")
    _audit(
        AuditAction.EVENT_FETCHED,
        AuditStatus.SUCCESS,
        request_id=request_id,
        source=source,
        event_id=event_id,
        detail="event fetched",
    )
    return StoredEvent(**record)


@app.post(
    "/webhooks/{source}/{event_id}/replay", response_model=ReplayResponse
)
def replay_event(
    source: str, event_id: str, request: Request
) -> ReplayResponse:
    request_id: str = getattr(request.state, "request_id", uuid4().hex)
    handler = _handler_for(source, request_id)
    record = store.get_event(event_id, source)
    if record is None:
        _audit(
            AuditAction.EVENT_NOT_FOUND,
            AuditStatus.NOT_FOUND,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="event not found for replay",
        )
        _http_error(404, "Event not found")
    envelope = handler.build_replay_envelope(event_id, record["payload"])
    _audit(
        AuditAction.REPLAY_BUILT,
        AuditStatus.SUCCESS,
        request_id=request_id,
        source=source,
        event_id=event_id,
        detail="replay envelope built",
    )
    return ReplayResponse(
        event_id=event_id,
        source=source,
        envelope=envelope,
        replayed_at=datetime.now(timezone.utc).isoformat(),
    )

