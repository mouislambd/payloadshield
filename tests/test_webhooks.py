from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

os.environ.setdefault(
    "PAYLOADSHIELD_DB_PATH",
    str(Path(tempfile.gettempdir()) / "payloadshield-test-default.db"),
)

import pytest
from fastapi.testclient import TestClient

from app import main
from app.audit import AuditAction, AuditStatus
from app.config import settings
from app.handlers.base import BaseWebhookHandler
from app.handlers.bkash import BkashWebhookHandler
from app.handlers.creators import (
    BkashHandlerCreator,
    GitHubHandlerCreator,
    StripeHandlerCreator,
    WebhookHandlerCreator,
)
from app.handlers.factory import WebhookHandlerFactory
from app.handlers.github import GitHubWebhookHandler
from app.handlers.stripe import StripeWebhookHandler
from app.storage import EventStore

GITHUB_PAYLOAD = {
    "action": "push",
    "sender": {"login": "octocat", "email": "octocat@example.com"},
    "token": "ghp_supersecretvalue",
    "repository": {"full_name": "octo/repo"},
}

BKASH_PAYLOAD = {
    "trx_id": "TXN001",
    "customer_msisdn": "01712345678",
    "amount": 250,
}

STRIPE_PAYLOAD = {
    "id": "evt_1Qx",
    "type": "payment_intent.succeeded",
    "data": {
        "object": {
            "id": "pi_123",
            "amount": 4200,
            "number": "4242424242424242",
            "receipt_email": "buyer@example.com",
            "api_key": "sk_test_secret",
        }
    },
}


def encode(payload: dict) -> bytes:
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def github_headers(body: bytes, event_id: str | None = None) -> dict[str, str]:
    digest = hmac.new(
        settings.github_webhook_secret.encode("utf-8"), body, hashlib.sha256
    ).hexdigest()
    headers = {
        "Content-Type": "application/json",
        "X-Signature": f"sha256={digest}",
    }
    if event_id is not None:
        headers["X-Event-Id"] = event_id
    return headers


def bkash_headers(body: bytes) -> dict[str, str]:
    digest = hmac.new(
        settings.bkash_webhook_secret.encode("utf-8"), body, hashlib.sha256
    ).hexdigest()
    return {"Content-Type": "application/json", "X-Signature": digest}


def stripe_headers(
    body: bytes, *, timestamp: int | None = None, secret: str | None = None
) -> dict[str, str]:
    stamp = str(int(time.time()) if timestamp is None else timestamp)
    key = (secret or settings.stripe_webhook_secret).encode("utf-8")
    digest = hmac.new(key, f"{stamp}.".encode() + body, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-Signature": f"t={stamp},v1={digest}",
    }


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    isolated_store = EventStore(db_path=str(tmp_path / "payloadshield-test.db"))
    monkeypatch.setattr(main, "store", isolated_store)
    with TestClient(main.app) as test_client:
        yield test_client


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "PayloadShield"}
    assert response.headers["X-Request-Id"]


def test_valid_github_webhook_persists_sanitized_payload(client: TestClient) -> None:
    body = encode(GITHUB_PAYLOAD)
    response = client.post(
        "/webhooks/github", content=body, headers=github_headers(body, "evt-1")
    )
    assert response.status_code == 200
    assert response.json() == {
        "event_id": "evt-1",
        "source": "github",
        "status": "processed",
        "message": "Event persisted",
    }

    stored = client.get("/webhooks/github/evt-1").json()
    assert stored["status"] == "processed"
    assert stored["payload"]["sender"]["email"] == "o***@example.com"
    assert stored["payload"]["token"] == "***REDACTED***"
    assert stored["payload"]["repository"] == {"full_name": "octo/repo"}


def test_invalid_signature_is_rejected(client: TestClient) -> None:
    body = encode(GITHUB_PAYLOAD)
    response = client.post(
        "/webhooks/github",
        content=body,
        headers={"Content-Type": "application/json", "X-Signature": "sha256=nope"},
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid signature"
    assert main.store.count() == 0


def test_missing_signature_is_rejected(client: TestClient) -> None:
    response = client.post("/webhooks/github", content=encode(GITHUB_PAYLOAD))
    assert response.status_code == 401


def test_duplicate_event_id_is_idempotent(client: TestClient) -> None:
    body = encode(GITHUB_PAYLOAD)
    headers = github_headers(body, "evt-duplicate")
    first = client.post("/webhooks/github", content=body, headers=headers)
    second = client.post("/webhooks/github", content=body, headers=headers)
    assert first.json()["status"] == "processed"
    assert second.json()["status"] == "duplicate_ignored"
    assert second.json()["message"] == "Duplicate event ignored"
    assert main.store.count() == 1


def test_fallback_event_id_is_body_sha256(client: TestClient) -> None:
    body = encode(GITHUB_PAYLOAD)
    response = client.post(
        "/webhooks/github", content=body, headers=github_headers(body)
    )
    expected_id = hashlib.sha256(body).hexdigest()
    assert response.json()["event_id"] == expected_id
    assert client.get(f"/webhooks/github/{expected_id}").status_code == 200


def test_replay_uses_factory_and_returns_sanitized_envelope(client: TestClient) -> None:
    body = encode(GITHUB_PAYLOAD)
    client.post(
        "/webhooks/github", content=body, headers=github_headers(body, "evt-replay")
    )
    response = client.post("/webhooks/github/evt-replay/replay")
    assert response.status_code == 200
    data = response.json()
    assert data["source"] == "github"
    assert data["event_id"] == "evt-replay"
    assert data["replayed_at"]
    envelope = data["envelope"]
    assert envelope["replay"] is True
    assert envelope["action"] == "push"
    assert envelope["repository"] == "octo/repo"
    assert envelope["payload"]["token"] == "***REDACTED***"


def test_bkash_masks_msisdn_keeping_last_four(client: TestClient) -> None:
    body = encode(BKASH_PAYLOAD)
    response = client.post(
        "/webhooks/bkash", content=body, headers=bkash_headers(body)
    )
    assert response.status_code == 200
    event_id = response.json()["event_id"]
    stored = client.get(f"/webhooks/bkash/{event_id}").json()
    assert stored["payload"]["customer_msisdn"] == "*******5678"
    assert stored["payload"]["trx_id"] == "TXN001"


def test_bkash_replay_envelope(client: TestClient) -> None:
    body = encode(BKASH_PAYLOAD)
    created = client.post(
        "/webhooks/bkash", content=body, headers=bkash_headers(body)
    ).json()
    response = client.post(f"/webhooks/bkash/{created['event_id']}/replay")
    assert response.status_code == 200
    envelope = response.json()["envelope"]
    assert envelope["trx_id"] == "TXN001"
    assert envelope["amount"] == 250
    assert envelope["payload"]["customer_msisdn"] == "*******5678"


def test_stripe_webhook_masks_card_and_pii(client: TestClient) -> None:
    body = encode(STRIPE_PAYLOAD)
    response = client.post(
        "/webhooks/stripe", content=body, headers=stripe_headers(body)
    )
    assert response.status_code == 200
    assert response.json()["source"] == "stripe"
    stored = client.get(
        f"/webhooks/stripe/{response.json()['event_id']}"
    ).json()
    data_object = stored["payload"]["data"]["object"]
    assert data_object["number"] == "************4242"
    assert data_object["receipt_email"] == "b***@example.com"
    assert data_object["api_key"] == "***REDACTED***"


def test_stripe_replay_envelope(client: TestClient) -> None:
    body = encode(STRIPE_PAYLOAD)
    created = client.post(
        "/webhooks/stripe", content=body, headers=stripe_headers(body)
    ).json()
    response = client.post(f"/webhooks/stripe/{created['event_id']}/replay")
    assert response.status_code == 200
    envelope = response.json()["envelope"]
    assert envelope["id"] == "evt_1Qx"
    assert envelope["type"] == "payment_intent.succeeded"
    assert envelope["object_id"] == "pi_123"
    assert envelope["amount"] == 4200


def test_stripe_rejects_invalid_and_stale_signatures(client: TestClient) -> None:
    body = encode(STRIPE_PAYLOAD)
    wrong_secret = client.post(
        "/webhooks/stripe", content=body, headers=stripe_headers(body, secret="wrong")
    )
    stale = client.post(
        "/webhooks/stripe",
        content=body,
        headers=stripe_headers(body, timestamp=int(time.time()) - 9999),
    )
    malformed = client.post(
        "/webhooks/stripe",
        content=body,
        headers={"Content-Type": "application/json", "X-Signature": "v1=deadbeef"},
    )
    assert wrong_secret.status_code == 401
    assert stale.status_code == 401
    assert malformed.status_code == 401
    assert main.store.count() == 0


def test_get_event_wrong_source_returns_404(client: TestClient) -> None:
    body = encode(GITHUB_PAYLOAD)
    client.post("/webhooks/github", content=body, headers=github_headers(body, "evt-x"))
    assert client.get("/webhooks/bkash/evt-x").status_code == 404
    assert client.get("/webhooks/github/missing").status_code == 404


def test_replay_missing_event_and_wrong_source_return_404(client: TestClient) -> None:
    body = encode(GITHUB_PAYLOAD)
    client.post("/webhooks/github", content=body, headers=github_headers(body, "evt-y"))
    assert client.post("/webhooks/github/missing/replay").status_code == 404
    assert client.post("/webhooks/bkash/evt-y/replay").status_code == 404


def test_unsupported_source_returns_404(client: TestClient) -> None:
    assert client.post("/webhooks/paypal", content=b"{}").status_code == 404
    assert client.get("/webhooks/paypal/anything").status_code == 404
    assert client.post("/webhooks/paypal/anything/replay").status_code == 404


def test_invalid_json_returns_400(client: TestClient) -> None:
    body = b"not-json"
    response = client.post(
        "/webhooks/github", content=body, headers=github_headers(body)
    )
    assert response.status_code == 400


def test_non_object_json_returns_400(client: TestClient) -> None:
    body = b"[1, 2, 3]"
    response = client.post(
        "/webhooks/github", content=body, headers=github_headers(body)
    )
    assert response.status_code == 400
    assert main.store.count() == 0


def test_creators_are_abstract_and_produce_handlers() -> None:
    with pytest.raises(TypeError):
        WebhookHandlerCreator()

    products = (
        (GitHubHandlerCreator(), GitHubWebhookHandler),
        (BkashHandlerCreator(), BkashWebhookHandler),
        (StripeHandlerCreator(), StripeWebhookHandler),
    )
    for creator, handler_class in products:
        handler = creator.create_handler()
        assert isinstance(handler, handler_class)
        assert handler.source == creator.source

    assert isinstance(WebhookHandlerFactory.create("stripe"), StripeWebhookHandler)


def test_factory_creator_registry_is_extensible() -> None:
    class DummyHandler(BaseWebhookHandler):
        source = "dummy"
        secret_default = "dummy-secret"

    class DummyCreator(WebhookHandlerCreator):
        source = "dummy"

        def create_handler(self) -> BaseWebhookHandler:
            return DummyHandler(self.secret)

    original = dict(WebhookHandlerFactory._creators)
    try:
        WebhookHandlerFactory.register_creator(DummyCreator)
        assert WebhookHandlerFactory.is_supported("DUMMY")
        assert isinstance(WebhookHandlerFactory.create("dummy"), DummyHandler)
        assert "stripe" in WebhookHandlerFactory.sources()
        WebhookHandlerFactory.unregister("dummy")
        assert not WebhookHandlerFactory.is_supported("dummy")
    finally:
        WebhookHandlerFactory._creators.clear()
        WebhookHandlerFactory._creators.update(original)


def test_audit_trail_records_outcomes_without_secrets(client: TestClient) -> None:
    body = encode(GITHUB_PAYLOAD)
    client.post("/webhooks/github", content=body, headers=github_headers(body, "evt-a"))
    actions = [row["action"] for row in main.store.audit_trail("evt-a")]
    assert AuditAction.SIGNATURE_VERIFIED.value in actions
    assert AuditAction.EVENT_STORED.value in actions
    assert AuditAction.REQUEST_COMPLETED.value in actions
    assert AuditStatus.SUCCESS.value in {
        row["status"] for row in main.store.audit_trail("evt-a")
    }
    for row in main.store.audit_trail("evt-a"):
        assert "ghp_supersecretvalue" not in (row["detail"] or "")
        assert "octocat@example.com" not in (row["detail"] or "")


def test_logs_never_leak_secrets_or_pii(client: TestClient, caplog) -> None:
    caplog.set_level(logging.INFO, logger="payloadshield")
    body = encode(GITHUB_PAYLOAD)
    client.post("/webhooks/github", content=body, headers=github_headers(body, "evt-b"))
    assert "ghp_supersecretvalue" not in caplog.text
    assert "octocat@example.com" not in caplog.text
    assert AuditAction.EVENT_STORED.value in caplog.text
