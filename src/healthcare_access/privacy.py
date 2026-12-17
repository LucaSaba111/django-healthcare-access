"""Pseudonymisation and log hygiene helpers."""

from __future__ import annotations

import re

from django.utils.crypto import salted_hmac

from . import conf

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def normalize_identifier(identifier: str) -> str:
    """Login identifiers are compared case-insensitively everywhere (lookup, lockout, audit)."""
    return identifier.strip().casefold()


def pseudonym(value: str, *, purpose: str = "subject") -> str:
    """Keyed, stable pseudonym (HMAC-SHA256).

    Lets security events about the same identifier be correlated without storing it. A plain hash
    would not do: a username or a Codice Fiscale has so little entropy that it can be brute-forced.
    """
    key = conf.get("PSEUDONYM_KEY")
    digest = salted_hmac(f"healthcare_access.{purpose}", normalize_identifier(value), secret=key, algorithm="sha256")
    return digest.hexdigest()[:32]


def clean(value: object, max_length: int = 200) -> str:
    """Strip control characters (CR/LF log forging) and cap the length of untrusted text."""
    return _CONTROL.sub("", str(value))[:max_length]
