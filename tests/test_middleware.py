from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

os.environ.setdefault(
    "PAYLOADSHIELD_DB_PATH",
    str(Path(tempfile.gettempdir()) / "payloadshield-test-middleware.db"),
)

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app import main
from app.config import settings
from app.security.middleware import SECURITY_HEADERS, SecurityMiddleware
from app.storage import EventStore

EXPECTED_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
}


def assert_security_headers(response: Any) -> None:
    for name, expected in EXPECTED_SECURITY_HEADERS.items():
        assert response.headers[name] == expected
    # The exported constant must describe exactly what is emitted.
    assert SECURITY_HEADERS == EXPECTED_SECURITY_HEADERS


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    isolated_store = EventStore(db_path=str(tmp_path / "payloadshield-mw.db"))
    monkeypatch.setattr(main, "store", isolated_store)
    with TestClient(main.app) as test_client:
        yield test_client


def build_small_app(max_body_bytes: int = 1024) -> tuple[FastAPI, dict[str, Any]]:
    """A minimal app wrapped only by SecurityMiddleware."""
    seen: dict[str, Any] = {"submit_called": False}
    small_app = FastAPI()
    small_app.add_middleware(SecurityMiddleware, max_body_bytes=max_body_bytes)

    @small_app.get("/echo")
    def echo(request: Request) -> dict[str, Any]:
        return {
            "request_id": getattr(request.state, "request_id", None),
            "header": request.headers.get("x-request-id"),
        }

    @small_app.post("/submit")
    async def submit(request: Request) -> dict[str, Any]:
        seen["submit_called"] = True
        body = await request.body()
        return {"length": len(body)}

    @small_app.get("/boom")
    def boom() -> None:
        raise RuntimeError("db exploded token=ghp_supersecretvalue Traceback")

    return small_app, seen


def test_health_carries_security_headers_and_generated_request_id(
    client: TestClient,
) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert_security_headers(response)
    request_id = response.headers["X-Request-Id"]
    assert request_id

    second = client.get("/health")
    assert second.headers["X-Request-Id"]
    assert second.headers["X-Request-Id"] != request_id


def test_forwarded_request_id_is_echoed_on_main_app(client: TestClient) -> None:
    response = client.get("/health", headers={"X-Request-ID": "req-forwarded-123"})
    assert response.status_code == 200
    assert response.headers["X-Request-Id"] == "req-forwarded-123"
    assert_security_headers(response)


def test_forwarded_request_id_is_stored_on_request_state() -> None:
    small_app, _seen = build_small_app()
    with TestClient(small_app) as small_client:
        forwarded = small_client.get(
            "/echo", headers={"X-Request-ID": "req-state-456"}
        )
        assert forwarded.status_code == 200
        body = forwarded.json()
        assert body["request_id"] == "req-state-456"
        assert body["header"] == "req-state-456"
        assert forwarded.headers["X-Request-Id"] == "req-state-456"

        generated = small_client.get("/echo")
        generated_body = generated.json()
        assert generated_body["request_id"]
        assert generated_body["request_id"] == generated.headers["X-Request-Id"]
        assert generated_body["header"] == generated_body["request_id"]
        assert_security_headers(generated)


def test_forwarded_request_id_reaches_main_app_audit_rows(
    client: TestClient,
) -> None:
    # Handlers in main.py read the correlation id from request.state,
    # so audit rows carrying the forwarded id prove state storage there.
    payload = {"action": "push"}
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    digest = hmac.new(
        settings.github_webhook_secret.encode("utf-8"), body, hashlib.sha256
    ).hexdigest()
    response = client.post(
        "/webhooks/github",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-Signature": f"sha256={digest}",
            "X-Event-Id": "evt-mw-forwarded",
            "X-Request-ID": "req-audit-789",
        },
    )
    assert response.status_code == 200
    assert response.headers["X-Request-Id"] == "req-audit-789"
    rows = main.store.audit_trail("evt-mw-forwarded")
    assert rows
    assert all(row["request_id"] == "req-audit-789" for row in rows)


def test_oversized_body_returns_413_before_main_handler(client: TestClient) -> None:
    big = b"x" * (main.MAX_BODY_BYTES + 1)
    response = client.post(
        "/webhooks/github", content=big, headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413
    assert response.json() == {"detail": "Payload too large"}
    assert_security_headers(response)
    assert response.headers["X-Request-Id"]
    assert main.store.count() == 0


def test_oversized_chunked_body_returns_413_without_reaching_handler() -> None:
    small_app, seen = build_small_app(max_body_bytes=10)
    with TestClient(small_app) as small_client:
        def chunks():
            yield b"x" * 6
            yield b"y" * 6

        response = small_client.post("/submit", content=chunks())
        assert response.status_code == 413
        assert response.json() == {"detail": "Payload too large"}
        assert seen["submit_called"] is False
        assert_security_headers(response)
        assert response.headers["X-Request-Id"]


def test_body_within_limit_reaches_handler_with_body_intact() -> None:
    small_app, seen = build_small_app(max_body_bytes=10)
    with TestClient(small_app) as small_client:
        response = small_client.post("/submit", content=b"hello")
        assert response.status_code == 200
        assert response.json() == {"length": 5}
        assert seen["submit_called"] is True


def test_unhandled_exception_returns_redacted_500() -> None:
    small_app, _seen = build_small_app()
    # Default TestClient config: a correctly catching middleware must
    # return the 500 response instead of letting the exception escape.
    with TestClient(small_app) as small_client:
        response = small_client.get(
            "/boom", headers={"X-Request-ID": "req-boom-500"}
        )
        assert response.status_code == 500
        assert response.json() == {"detail": "Internal server error"}
        assert "ghp_supersecretvalue" not in response.text
        assert "db exploded" not in response.text
        assert "Traceback" not in response.text
        assert "RuntimeError" not in response.text
        assert_security_headers(response)
        assert response.headers["X-Request-Id"] == "req-boom-500"


def test_unhandled_exception_in_main_app_is_redacted_500(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("connection failed ghp_supersecretvalue Traceback")

    monkeypatch.setattr(main.store, "save_event", explode)
    payload = {"action": "push"}
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    digest = hmac.new(
        settings.github_webhook_secret.encode("utf-8"), body, hashlib.sha256
    ).hexdigest()
    response = client.post(
        "/webhooks/github",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-Signature": f"sha256={digest}",
            "X-Event-Id": "evt-mw-boom",
            "X-Request-ID": "req-main-boom",
        },
    )
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}
    assert "ghp_supersecretvalue" not in response.text
    assert "Traceback" not in response.text
    assert_security_headers(response)
    assert response.headers["X-Request-Id"] == "req-main-boom"
    assert main.store.count() == 0


def test_security_headers_present_on_error_responses(client: TestClient) -> None:
    response = client.get("/webhooks/github/missing-event")
    assert response.status_code == 404
    assert_security_headers(response)
    assert response.headers["X-Request-Id"]
