"""Source-to-creator registry facade over the Factory Method hierarchy.

Routes call ``WebhookHandlerFactory.create(source)``; the factory resolves the
source to a ``WebhookHandlerCreator`` and delegates product construction to its
``create_handler()`` method. Adding a source needs a new creator and one
registration call — no route changes and no conditional branching.
"""

from __future__ import annotations

from app.handlers.base import BaseWebhookHandler
from app.handlers.creators import (
    BkashHandlerCreator,
    GitHubHandlerCreator,
    StripeHandlerCreator,
    WebhookHandlerCreator,
)


class UnsupportedSourceError(ValueError):
    """Raised when no creator is registered for the requested source."""


class WebhookHandlerFactory:
    """Looks up creators by source and asks them to create handlers."""

    _creators: dict[str, type[WebhookHandlerCreator]] = {}

    @classmethod
    def register_creator(cls, creator: type[WebhookHandlerCreator]) -> None:
        """Register one creator class under its ``source`` identifier."""
        cls._creators[creator.source.lower()] = creator

    @classmethod
    def register_creators(cls, *creators: type[WebhookHandlerCreator]) -> None:
        """Register several creator classes at once."""
        for creator in creators:
            cls.register_creator(creator)

    @classmethod
    def unregister(cls, source: str) -> None:
        """Remove a source's creator (useful for plugins/tests)."""
        cls._creators.pop(source.strip().lower(), None)

    @classmethod
    def create(cls, source: str) -> BaseWebhookHandler:
        """Return a handler built by the creator registered for ``source``."""
        key = source.strip().lower()
        try:
            creator_class = cls._creators[key]
        except KeyError as exc:
            raise UnsupportedSourceError(
                f"Unsupported webhook source: {source!r}"
            ) from exc
        return creator_class().create_handler()

    @classmethod
    def sources(cls) -> tuple[str, ...]:
        """Return all registered source names in sorted order."""
        return tuple(sorted(cls._creators))

    @classmethod
    def is_supported(cls, source: str) -> bool:
        """Return whether ``source`` has a registered creator."""
        return source.strip().lower() in cls._creators


WebhookHandlerFactory.register_creators(
    GitHubHandlerCreator, BkashHandlerCreator, StripeHandlerCreator
)
