"""SQLite-backed idempotent event storage."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator

from app.config import settings


class _ReplayConflict(Exception):
    """Internal signal that a (source, nonce) replay window is still active."""


class EventStore:
    """Persists sanitized webhook events with primary-key idempotency."""

    def __init__(self, db_path: str = settings.db_path) -> None:
        self.db_path = db_path
        self._initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(
            self.db_path, check_same_thread=False, timeout=30
        )
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_events (
                    event_id     TEXT PRIMARY KEY,
                    source       TEXT NOT NULL,
                    status       TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at   TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS transactions (
                    trx_id TEXT PRIMARY KEY,
                    source  TEXT NOT NULL,
                    event_id TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS replay_nonces (
                    source  TEXT NOT NULL,
                    nonce   TEXT NOT NULL,
                    seen_at REAL NOT NULL,
                    PRIMARY KEY (source, nonce)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_audit (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id  TEXT NOT NULL,
                    event_id    TEXT,
                    source      TEXT,
                    action      TEXT NOT NULL,
                    status      TEXT NOT NULL,
                    detail      TEXT,
                    created_at  TEXT NOT NULL
                )
                """
            )

    @staticmethod
    def _claim_nonce(
        connection: sqlite3.Connection,
        source: str,
        nonce: str,
        window_seconds: int,
    ) -> None:
        """Atomically claim ``(source, nonce)`` inside the caller's transaction."""
        now = time.time()
        row = connection.execute(
            "SELECT seen_at FROM replay_nonces WHERE source = ? AND nonce = ?",
            (source, nonce),
        ).fetchone()
        if row is not None and now - float(row["seen_at"]) <= window_seconds:
            raise _ReplayConflict
        connection.execute(
            """
            INSERT INTO replay_nonces (source, nonce, seen_at)
            VALUES (?, ?, ?)
            ON CONFLICT(source, nonce) DO UPDATE SET seen_at = excluded.seen_at
            """,
            (source, nonce, now),
        )

    def is_replay_nonce(
        self, source: str, nonce: str, window_seconds: int
    ) -> bool:
        """Return whether ``(source, nonce)`` was seen within the replay window."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT seen_at FROM replay_nonces WHERE source = ? AND nonce = ?",
                (source, nonce),
            ).fetchone()
        return row is not None and time.time() - float(row["seen_at"]) <= window_seconds

    def save_event(
        self,
        event_id: str,
        source: str,
        status: str,
        payload: dict,
        *,
        replay_window_seconds: int = 0,
    ) -> bool:
        """Insert an event atomically.

        Returns True when inserted, False when the event_id already exists or
        when the ``(source, event_id)`` replay window is still active.
        An existing row is never overwritten.
        """
        payload_json = json.dumps(payload, sort_keys=True)
        created_at = datetime.now(timezone.utc).isoformat()
        try:
            with self._connect() as connection:
                if replay_window_seconds > 0:
                    self._claim_nonce(
                        connection, source, event_id, replay_window_seconds
                    )
                connection.execute(
                    """
                    INSERT INTO webhook_events
                        (event_id, source, status, payload_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (event_id, source, status, payload_json, created_at),
                )
            return True
        except (sqlite3.IntegrityError, _ReplayConflict):
            return False

    def get_event(self, event_id: str, source: str | None = None) -> dict | None:
        """Return a stored event, optionally restricted to a source."""
        with self._connect() as connection:
            if source is None:
                row = connection.execute(
                    "SELECT * FROM webhook_events WHERE event_id = ?", (event_id,)
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT * FROM webhook_events "
                    "WHERE event_id = ? AND source = ?",
                    (event_id, source),
                ).fetchone()
        if row is None:
            return None
        return {
            "event_id": row["event_id"],
            "source": row["source"],
            "status": row["status"],
            "payload": json.loads(row["payload_json"]),
            "created_at": row["created_at"],
        }

    def save_payment(
        self,
        trx_id: str,
        source: str,
        event_id: str,
        payload: dict,
        *,
        replay_window_seconds: int = 0,
    ) -> bool:
        """Atomically store a payment transaction, replay nonce and its event.

        The ``transactions.trx_id`` primary key makes duplicate-transaction
        races impossible: only the first request for a given ``trx_id``
        inserts anything; later ones get ``False`` and store nothing.
        """
        payload_json = json.dumps(payload, sort_keys=True)
        created_at = datetime.now(timezone.utc).isoformat()
        try:
            with self._connect() as connection:
                if replay_window_seconds > 0:
                    self._claim_nonce(
                        connection, source, event_id, replay_window_seconds
                    )
                connection.execute(
                    """
                    INSERT INTO transactions (trx_id, source, event_id)
                    VALUES (?, ?, ?)
                    """,
                    (trx_id, source, event_id),
                )
                connection.execute(
                    """
                    INSERT INTO webhook_events
                        (event_id, source, status, payload_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (event_id, source, "processed", payload_json, created_at),
                )
            return True
        except (sqlite3.IntegrityError, _ReplayConflict):
            return False

    def count(self) -> int:
        """Total stored events (primarily useful for tests/observability)."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS total FROM webhook_events"
            ).fetchone()
        return int(row["total"])

    def record_audit(
        self,
        *,
        request_id: str,
        action: str,
        status: str,
        source: str | None = None,
        event_id: str | None = None,
        detail: str | None = None,
    ) -> None:
        """Append an audit row containing only identifiers and fixed codes."""
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO webhook_audit
                    (request_id, event_id, source, action, status, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    event_id,
                    source,
                    action,
                    status,
                    detail,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

    def audit_trail(self, event_id: str) -> list[dict]:
        """Return the audit rows recorded for an event, oldest first."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM webhook_audit WHERE event_id = ? ORDER BY id",
                (event_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def audit_count(self) -> int:
        """Total audit rows (primarily useful for tests/observability)."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS total FROM webhook_audit"
            ).fetchone()
        return int(row["total"])
