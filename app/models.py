"""Pydantic v2 request/response models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

EventStatus = Literal["processed", "duplicate_ignored"]


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str


class WebhookEventResult(BaseModel):
    event_id: str
    source: str
    status: EventStatus
    message: str | None = None


class StoredEvent(BaseModel):
    event_id: str
    source: str
    status: str
    payload: dict = Field(default_factory=dict)
    created_at: str


class ReplayResponse(BaseModel):
    event_id: str
    source: str
    envelope: dict
    replayed_at: str
