"""GoF Factory Method creators: one creator per webhook source.

A creator owns the decision of which concrete ``BaseWebhookHandler`` product to
instantiate. ``WebhookHandlerFactory`` only resolves a source to its creator and
calls ``create_handler()``; it never constructs a handler itself.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from app.handlers.base import BaseWebhookHandler
from app.handlers.bkash import BkashWebhookHandler
from app.handlers.github import GitHubWebhookHandler
from app.handlers.stripe import StripeWebhookHandler


class WebhookHandlerCreator(ABC):
    """Creator role of the Factory Method pattern.

    Subclasses declare ``source`` and override :meth:`create_handler` to return
    the matching handler product. An optional ``secret`` supports per-creator
    configuration and deterministic tests.
    """

    @property
    @abstractmethod
    def source(self) -> str:
        """Lowercase source identifier this creator produces handlers for."""

    def __init__(self, secret: str | None = None) -> None:
        self.secret = secret

    @abstractmethod
    def create_handler(self) -> BaseWebhookHandler:
        """Construct and return a fresh handler product."""


class GitHubHandlerCreator(WebhookHandlerCreator):
    """Creator for GitHub webhook handlers."""

    source = "github"

    def create_handler(self) -> BaseWebhookHandler:
        return GitHubWebhookHandler(self.secret)


class BkashHandlerCreator(WebhookHandlerCreator):
    """Creator for bKash webhook handlers."""

    source = "bkash"

    def create_handler(self) -> BaseWebhookHandler:
        return BkashWebhookHandler(self.secret)


class StripeHandlerCreator(WebhookHandlerCreator):
    """Creator for Stripe webhook handlers."""

    source = "stripe"

    def create_handler(self) -> BaseWebhookHandler:
        return StripeWebhookHandler(self.secret)
