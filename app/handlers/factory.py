"""Registry-based Factory Method for webhook handlers.

Routes only know ``WebhookHandlerFactory.create(source)``. Adding a source means
declaring a ``BaseWebhookHandler`` subclass and registering it; no route or
factory branch has to change.
"""

from __future__ import annotations

from app.handlers.base import BaseWebhookHandler
from app.handlers.bkash import BkashWebhookHandler
from app.handlers.github import GitHubWebhookHandler
from app.handlers.stripe import StripeWebhookHandler


class UnsupportedSourceError(ValueError):
    """Raised when no handler is registered for the requested source."""


class WebhookHandlerFactory:
    """Creates fresh handler instances from a source-name registry."""

    _registry: dict[str, type[BaseWebhookHandler]] = {}

    @classmethod
    def register(cls, handler: type[BaseWebhookHandler]) -> None:
        """Register one handler class under its ``source`` identifier."""
        cls._registry[handler.source.lower()] = handler

    @classmethod
    def register_all(cls, *handlers: type[BaseWebhookHandler]) -> None:
        """Register several handler classes at once."""
        for handler in handlers:
            cls.register(handler)

    @classmethod
    def unregister(cls, source: str) -> None:
        """Remove a source from the registry (useful for plugins/tests)."""
        cls._registry.pop(source.strip().lower(), None)

    @classmethod
    def create(cls, source: str) -> BaseWebhookHandler:
        """Return a new handler for ``source`` or raise ``UnsupportedSourceError``."""
        key = source.strip().lower()
        try:
            handler_class = cls._registry[key]
        except KeyError as exc:
            raise UnsupportedSourceError(f"Unsupported webhook source: {source!r}") from exc
        return handler_class()

    @classmethod
    def sources(cls) -> tuple[str, ...]:
        """Return all registered source names in sorted order."""
        return tuple(sorted(cls._registry))

    @classmethod
    def is_supported(cls, source: str) -> bool:
        """Return whether ``source`` has a registered handler."""
        return source.strip().lower() in cls._registry


WebhookHandlerFactory.register_all(
    GitHubWebhookHandler, BkashWebhookHandler, StripeWebhookHandler
)
