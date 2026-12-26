"""Reusable ASGI security middleware for Starlette/FastAPI applications.

``SecurityMiddleware`` is a pure ASGI middleware (no ``BaseHTTPMiddleware``),
so it can wrap any ASGI app. For HTTP requests it:

* assigns a request id (forwarding a valid inbound ``X-Request-ID`` when
  present) and stores it as ``request.state.request_id``;
* rejects raw bodies larger than ``max_body_bytes`` with a redacted ``413``
  JSON response before the downstream app / route handlers run;
* sets strict API security headers on every HTTP response; and
* converts unhandled downstream exceptions into a fixed, redacted ``500``
  JSON response with no exception text or stack traces.
"""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, MutableMapping
from uuid import uuid4

try:  # Starlette/FastAPI are runtime dependencies of the host app.
    from starlette.types import ASGIApp, Message, Receive, Scope, Send
except Exception:  # pragma: no cover - typing-only fallback
    ASGIApp = Callable[..., Awaitable[None]]  # type: ignore[assignment,misc]
    Message = MutableMapping[str, Any]  # type: ignore[assignment,misc]
    Receive = Callable[[], Awaitable[Any]]
    Scope = MutableMapping[str, Any]
    Send = Callable[[Message], Awaitable[None]]

from app.security.redactor import redact_payload

MAX_BODY_BYTES = 1024 * 1024
DEFAULT_MAX_BODY_BYTES = MAX_BODY_BYTES

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
}

_REQUEST_ID_HEADER = b"x-request-id"
_SECURITY_HEADER_NAMES = frozenset(
    name.lower().encode("latin-1") for name in SECURITY_HEADERS
) | {_REQUEST_ID_HEADER}
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# Accept a few obvious keyword aliases for the body limit so callers using
# ``add_middleware(SecurityMiddleware, max_body_size=...)`` etc. still work.
_LIMIT_ALIASES = (
    "max_body_size",
    "max_bytes",
    "max_payload_bytes",
    "max_payload_size",
    "max_request_body_bytes",
    "max_request_size",
    "max_content_length",
    "body_limit",
    "body_size_limit",
    "max_request_body_size",
    "limit",
)


def _valid_request_id(value: Any) -> str | None:
    """Return ``value`` if it is a safe request id, otherwise ``None``."""
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate or len(candidate) > 128:
        return None
    if any(ord(char) < 33 or ord(char) > 126 for char in candidate):
        return None
    return candidate


class SecurityMiddleware:
    """ASGI middleware enforcing body-size, headers, request ids and 500s."""

    def __init__(
        self,
        app: ASGIApp,
        max_body_bytes: int = MAX_BODY_BYTES,
        **kwargs: Any,
    ) -> None:
        self.app = app
        limit: Any = max_body_bytes
        for alias in _LIMIT_ALIASES:
            if alias in kwargs:
                limit = kwargs.pop(alias)
                break
        # Tolerate (and ignore) any other keyword arguments for forward
        # compatibility with callers passing extra middleware options.
        self.max_body_bytes = int(limit)
        # Alias attributes, mirroring the accepted parameter names.
        self.max_body_size = self.max_body_bytes
        self.max_bytes = self.max_body_bytes
        self.limit = self.max_body_bytes
        self.security_headers = dict(SECURITY_HEADERS)

    # -- request id -----------------------------------------------------

    @staticmethod
    def _resolve_request_id(scope: Scope) -> str:
        headers: Any = scope.get("headers") or []
        for raw_name, raw_value in headers:
            if raw_name.lower() == _REQUEST_ID_HEADER:
                forwarded = _valid_request_id(
                    raw_value.decode("latin-1", errors="ignore")
                )
                if forwarded is not None:
                    return forwarded
                break
        state = scope.get("state")
        if isinstance(state, dict):
            existing = _valid_request_id(state.get("request_id"))
            if existing is not None:
                return existing
        return uuid4().hex

    @staticmethod
    def _store_request_id(scope: Scope, request_id: str) -> None:
        state = scope.setdefault("state", {})
        if isinstance(state, dict):
            state["request_id"] = request_id
        headers = [
            (name, value)
            for name, value in (scope.get("headers") or [])
            if name.lower() != _REQUEST_ID_HEADER
        ]
        headers.append((_REQUEST_ID_HEADER, request_id.encode("latin-1")))
        scope["headers"] = headers

    # -- responses ------------------------------------------------------

    def _headers_for(self, request_id: str) -> list[tuple[bytes, bytes]]:
        headers = [
            (name.lower().encode("latin-1"), value.encode("latin-1"))
            for name, value in SECURITY_HEADERS.items()
        ]
        headers.append((_REQUEST_ID_HEADER, request_id.encode("latin-1")))
        return headers

    async def _send_error(
        self, send: Send, status_code: int, detail: str, request_id: str
    ) -> None:
        redacted = redact_payload(detail)
        body = json.dumps(
            {"detail": redacted if isinstance(redacted, str) else str(redacted)}
        ).encode("utf-8")
        headers = self._headers_for(request_id)
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(body)).encode("latin-1")))
        await send(
            {"type": "http.response.start", "status": status_code, "headers": headers}
        )
        await send({"type": "http.response.body", "body": body})

    # -- ASGI entry point ------------------------------------------------

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        request_id = self._resolve_request_id(scope)
        self._store_request_id(scope, request_id)

        response_started = False

        async def send_with_security_headers(message: Message) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
                headers = [
                    (name, value)
                    for name, value in (message.get("headers") or [])
                    if name.lower() not in _SECURITY_HEADER_NAMES
                ]
                headers.extend(self._headers_for(request_id))
                message = {**message, "headers": headers}
            await send(message)

        try:
            # Fast path: a declared Content-Length over the limit is
            # rejected without reading the body at all.
            content_length: int | None = None
            has_transfer_encoding = False
            for raw_name, raw_value in scope.get("headers") or []:
                if raw_name.lower() == b"content-length":
                    try:
                        content_length = int(raw_value.decode("latin-1").strip())
                    except (ValueError, AttributeError):
                        content_length = None
                elif raw_name.lower() == b"transfer-encoding":
                    has_transfer_encoding = True
            if content_length is not None and content_length > self.max_body_bytes:
                await self._send_error(
                    send, 413, "Payload too large", request_id
                )
                return

            method = str(scope.get("method", "")).upper()
            if method not in _BODY_METHODS and not has_transfer_encoding:
                await self.app(scope, receive, send_with_security_headers)
                return

            # Buffer the raw body (bounded by the limit) so it can be
            # counted here and replayed verbatim to the downstream app.
            body_parts: list[bytes] = []
            total = 0
            disconnected = False
            while True:
                message = await receive()
                if message.get("type") == "http.disconnect":
                    disconnected = True
                    break
                if message.get("type") != "http.request":
                    continue
                chunk = message.get("body") or b""
                total += len(chunk)
                if total > self.max_body_bytes:
                    await self._send_error(
                        send, 413, "Payload too large", request_id
                    )
                    return
                body_parts.append(chunk)
                if not message.get("more_body", False):
                    break
            if disconnected:
                return

            body = b"".join(body_parts)
            replay_sent = False

            async def receive_replay() -> Message:
                nonlocal replay_sent
                if not replay_sent:
                    replay_sent = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.disconnect"}

            await self.app(scope, receive_replay, send_with_security_headers)
        except Exception:
            # Never leak exception text or stack traces to clients. If the
            # downstream app already started its response we cannot replace
            # it with a 500, so let the exception propagate in that case.
            if response_started:
                raise
            await self._send_error(
                send, 500, "Internal server error", request_id
            )
