"""Reusable contract and template methods for webhook handlers.

Concrete handlers are deliberately declarative: they declare ``source`` plus a
few class attributes and inherit signature verification, sanitization and
replay-envelope construction from this class. A handler overrides a method only
when its wire protocol genuinely differs (see the Stripe handler).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import hashlib
import hmac
import re
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any, cast

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

MaskFn = Callable[[str], str]


def mask_email(value: str) -> str:
    """Keep the first local character and the full domain of an address."""
    local, separator, domain = value.partition("@")
    if not separator or not domain:
        return "***"
    return f"{(local[:1] or '*')}***@{domain}"


def keep_last(value: str, digits: int = 4) -> str:
    """Mask a numeric identifier (MSISDN/card) while keeping its last N digits."""
    numbers = "".join(character for character in str(value) if character.isdigit())
    if not numbers:
        return "****"
    if len(numbers) <= digits:
        return "*" * len(numbers)
    return "*" * (len(numbers) - digits) + numbers[-digits:]


def redact(value: str) -> str:
    """Fully redact a secret-like value."""
    return "***REDACTED***"


COMMON_MASK_RULES: Mapping[str, MaskFn] = MappingProxyType(
    {
        "email": mask_email,
        "token": redact,
        "secret": redact,
        "password": redact,
        "passwd": redact,
        "authorization": redact,
        "api_key": redact,
        "apikey": redact,
    }
)


class BaseWebhookHandler(ABC):
    """Abstract factory product for one webhook source.

    Subclasses supply:

    ``source``
        Unique lowercase identifier used by ``WebhookHandlerFactory``.
    ``secret_default``
        HMAC secret to use when none is injected (from application settings).
    ``signature_prefix``
        Literal prefix before the hex digest in ``X-Signature``, if any.
    ``mask_rules``
        Extra substring-to-masker rules merged over ``COMMON_MASK_RULES``.
    ``replay_fields`` / ``replay_paths``
        Top-level keys to copy from the stored payload into the replay envelope.

    The three template methods below are shared by every handler; overriding
    them is supported for protocols with a different signature format.
    """

    @property
    @abstractmethod
    def source(self) -> str:
        """Unique lowercase webhook source identifier."""

    secret_default: str = ""
    signature_prefix: str = ""
    mask_rules: Mapping[str, MaskFn] = MappingProxyType({})
    replay_fields: tuple[str, ...] = ()
    replay_paths: Mapping[str, tuple[str, ...]] = MappingProxyType({})

    def __init__(self, secret: str | None = None) -> None:
        self.secret = secret if secret is not None else self.secret_default

    def _hmac_hex(self, message: bytes) -> str:
        """Compute the shared HMAC-SHA256 hex digest for ``message``."""
        return hmac.new(
            self.secret.encode("utf-8"), message, hashlib.sha256
        ).hexdigest()

    def verify_signature(self, raw_body: bytes, signature: str | None) -> bool:
        """Verify ``<signature_prefix><hex digest>`` in constant time."""
        if not signature:
            return False
        expected = f"{self.signature_prefix}{self._hmac_hex(raw_body)}"
        return hmac.compare_digest(expected, signature)

    def sanitize(self, payload: dict) -> dict:
        """Return a deep copy with common and source-specific masks applied."""
        rules = {**COMMON_MASK_RULES, **self.mask_rules}
        return cast(dict, self.sanitize_recursive(payload, rules))

    def build_replay_envelope(self, event_id: str, payload: dict) -> dict:
        """Build the standard envelope plus the declared payload-derived fields."""
        envelope: dict[str, Any] = {
            "event_id": event_id,
            "source": self.source,
            "replay": True,
            "payload": payload,
        }
        for field in self.replay_fields:
            envelope[field] = self._extract(payload, (field,))
        for field, path in self.replay_paths.items():
            envelope[field] = self._extract(payload, path)
        return envelope

    @staticmethod
    def _extract(payload: dict, path: tuple[str, ...]) -> Any:
        """Safely walk a nested path, returning None when a key is missing."""
        node: Any = payload
        for key in path:
            if not isinstance(node, dict):
                return None
            node = node.get(key)
        return node

    @classmethod
    def sanitize_recursive(
        cls, node: object, rules: Mapping[str, MaskFn]
    ) -> object:
        """Apply key-based masks, then redact embedded emails/card numbers."""
        if isinstance(node, dict):
            cleaned: dict = {}
            for key, value in node.items():
                mask = next(
                    (fn for token, fn in rules.items() if token in str(key).lower()),
                    None,
                )
                if mask is not None and isinstance(value, str):
                    cleaned[key] = mask(value)
                else:
                    cleaned[key] = cls.sanitize_recursive(value, rules)
            return cleaned
        if isinstance(node, list):
            return [cls.sanitize_recursive(item, rules) for item in node]
        if isinstance(node, str):
            return CARD_RE.sub("[CARD_REDACTED]", EMAIL_RE.sub("***@***.***", node))
        return node
