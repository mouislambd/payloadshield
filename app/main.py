"""PayloadShield FastAPI application with structured audit logging."""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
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
from app.storage import EventStore

app = FastAPI(
    title="PayloadShield",
    description="Dynamic webhook verifier, PII sanitizer and replay engine.",
    version="1.0.0",
)

store = EventStore()


def _audit(
    action: AuditAction,
    status: AuditStatus,
    *,
    request_id: str = "",
    source: str | None = None,
    event_id: str | None = None,
    detail: str | None = None,
    duration_ms: float | None = None,
    method: str | None = None,
) -> None:
    """Persist an audit row and emit the same event as structured JSON."""
    store.record_audit(
        request_id=request_id,
        action=action.value,
        status=status.value,
        source=source,
        event_id=event_id,
        detail=detail,
    )
    log_audit(
        action,
        request_id=request_id,
        source=source,
        event_id=event_id,
        status=status.value,
        detail=detail,
        duration_ms=duration_ms,
        method=method,
    )


@app.middleware("http")
async def audit_request(request: Request, call_next):
    """Attach a correlation id and record every request's final outcome."""
    request_id = uuid4().hex
    request.state.request_id = request_id
    started = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        response.headers["X-Request-Id"] = request_id
        return response
    finally:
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
        raise HTTPException(status_code=404, detail=str(exc)) from exc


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
    handler = _handler_for(source, request_id)

    raw_body = await request.body()
    event_id = x_event_id or hashlib.sha256(raw_body).hexdigest()
    request.state.event_id = event_id

    if not handler.verify_signature(raw_body, x_signature):
        _audit(
            AuditAction.SIGNATURE_INVALID,
            AuditStatus.REJECTED,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="signature mismatch",
        )
        raise HTTPException(status_code=401, detail="Invalid signature")
    _audit(
        AuditAction.SIGNATURE_VERIFIED,
        AuditStatus.SUCCESS,
        request_id=request_id,
        source=source,
        event_id=event_id,
        detail="hmac verified",
    )

    try:
        payload = json.loads(raw_body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        _audit(
            AuditAction.JSON_INVALID,
            AuditStatus.REJECTED,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="malformed json",
        )
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
    if not isinstance(payload, dict):
        _audit(
            AuditAction.JSON_INVALID,
            AuditStatus.REJECTED,
            request_id=request_id,
            source=source,
            event_id=event_id,
            detail="payload is not an object",
        )
        raise HTTPException(status_code=400, detail="Payload must be a JSON object")

    sanitized = handler.sanitize(payload)
    inserted = store.save_event(event_id, source, "processed", sanitized)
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
        raise HTTPException(status_code=404, detail="Event not found")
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
        raise HTTPException(status_code=404, detail="Event not found")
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
