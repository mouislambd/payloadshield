import hashlib
import re
from typing import Any

SENSITIVE_KEYS = {"token", "secret", "password", "authorization", "signature", "api_key"}
PHONE_PATTERN = re.compile(r"\b(\+?8801|01)[3-9]\d{8}\b")
EMAIL_PATTERN = re.compile(r"([a-zA-Z0-9_.+-]{2})[a-zA-Z0-9_.+-]*(@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)")


def hash_identifier(value: Any) -> str:
    """Return a salt-free SHA-256 digest of an audit identifier."""
    return "sha256:" + hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def mask_string(value: str) -> str:
    value = PHONE_PATTERN.sub(lambda m: f"{m.group(0)[:4]}****{m.group(0)[-3:]}", value)
    value = EMAIL_PATTERN.sub(r"\1***\2", value)
    return value


def redact_payload(data: Any) -> Any:
    if isinstance(data, dict):
        return {
            k: "[REDACTED]" if k.lower() in SENSITIVE_KEYS else redact_payload(v)
            for k, v in data.items()
        }
    if isinstance(data, list):
        return [redact_payload(item) for item in data]
    if isinstance(data, str):
        return mask_string(data)
    return data