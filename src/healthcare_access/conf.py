"""Package settings, read lazily from ``settings.HEALTHCARE_ACCESS`` so tests can override them."""

from __future__ import annotations

from typing import Any

from django.conf import settings

DEFAULTS: dict[str, Any] = {
    # Brute-force protection
    "LOCKOUT_CACHE": "default",
    "LOCKOUT_ATTEMPTS": 5,  # failures for one (identifier, IP) pair before it is locked
    "LOCKOUT_WINDOW": 15 * 60,  # seconds in which failures are counted
    "LOCKOUT_COOLOFF": 15 * 60,  # how long a locked pair stays locked
    "ACCOUNT_ATTEMPTS": 20,  # failures on one identifier from any IP before only trusted IPs may try
    "ACCOUNT_WINDOW": 60 * 60,
    "IP_ATTEMPTS": 50,  # failures from one IP across all identifiers (password spraying)
    "IP_WINDOW": 60 * 60,
    "TRUSTED_IP_TTL": 30 * 24 * 60 * 60,  # an IP that logged in successfully stays trusted this long
    "TRUSTED_PROXY_COUNT": 0,  # reverse proxies in front of Django that append to X-Forwarded-For
    # Sessions
    "SESSION_IDLE_TIMEOUT": 15 * 60,
    "SESSION_ABSOLUTE_TIMEOUT": 8 * 60 * 60,
    "SESSION_PASSIVE_PATHS": (),  # paths that never count as user activity (e.g. a status poll)
    # Field encryption: base64url-encoded 32-byte keys, the first one is used to encrypt
    "FIELD_ENCRYPTION_KEYS": (),
    "ALLOW_PLAINTEXT_READ": False,  # only while migrating a column that held plaintext
    # Audit and privacy
    "PSEUDONYM_KEY": None,  # defaults to a key derived from SECRET_KEY
    "AUDIT_STORE_IP": True,
    "ROLE_ATTRIBUTE": "role",
    "CONSENT_PURPOSES": ("TERMS", "PRIVACY", "HEALTH_DATA"),
}


def get(name: str) -> Any:
    if name not in DEFAULTS:
        raise KeyError(f"unknown HEALTHCARE_ACCESS setting: {name}")
    return getattr(settings, "HEALTHCARE_ACCESS", {}).get(name, DEFAULTS[name])
