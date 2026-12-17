"""Brute-force protection that does not hand attackers an account-lockout DoS.

Three counters, each with its own purpose:

* ``pair``    - (identifier, IP). Hard lock after ``LOCKOUT_ATTEMPTS``: stops guessing from one source
                without locking the real user out, since they log in from a different address.
* ``account`` - identifier from any IP. A distributed attack would never trip the pair counter;
                above ``ACCOUNT_ATTEMPTS`` only IPs that already logged in successfully may try.
* ``ip``      - one IP across all identifiers (password spraying), locked above ``IP_ATTEMPTS``.

Counters are keyed by a keyed pseudonym of the identifier, so cache keys carry no personal data,
and are updated with atomic ``add``/``incr``. Attempts refused because of a lock are not counted:
otherwise an attacker could keep the lock alive forever.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from django.core.cache import caches

from . import conf
from .privacy import pseudonym

PREFIX = "healthcare_access:lockout"


def _now() -> float:
    return time.time()


def _cache():
    return caches[conf.get("LOCKOUT_CACHE")]


def _key(kind: str, *parts: str) -> str:
    return f"{PREFIX}:{kind}:{pseudonym('|'.join(parts), purpose='lockout')}"


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""
    retry_after: int = 0


def _incr(key: str, window: int) -> int:
    cache = _cache()
    cache.add(key, 0, timeout=window)  # starts a fixed window; no-op if the counter exists
    try:
        return cache.incr(key)
    except ValueError:  # expired between add and incr
        cache.add(key, 1, timeout=window)
        return 1


def _lock_remaining(key: str) -> int:
    until = _cache().get(key)
    if until is None:
        return 0
    return max(0, int(until - _now()))


def _lock(key: str, seconds: int) -> None:
    _cache().set(key, _now() + seconds, timeout=seconds)


def check(identifier: str, ip: str) -> Decision:
    """Decide whether a login attempt may be evaluated at all. Same answer for existing and unknown users."""
    remaining = _lock_remaining(_key("pair-lock", identifier, ip))
    if remaining:
        return Decision(False, "locked", remaining)
    remaining = _lock_remaining(_key("ip-lock", ip))
    if remaining:
        return Decision(False, "ip_locked", remaining)
    failures = _cache().get(_key("account", identifier), 0)
    if failures >= conf.get("ACCOUNT_ATTEMPTS") and not is_trusted(identifier, ip):
        return Decision(False, "account_protected", int(conf.get("ACCOUNT_WINDOW")))
    return Decision(True)


def register_failure(identifier: str, ip: str) -> None:
    cooloff = int(conf.get("LOCKOUT_COOLOFF"))
    if _incr(_key("pair", identifier, ip), int(conf.get("LOCKOUT_WINDOW"))) >= conf.get("LOCKOUT_ATTEMPTS"):
        _lock(_key("pair-lock", identifier, ip), cooloff)
        _cache().delete(_key("pair", identifier, ip))
    if _incr(_key("ip", ip), int(conf.get("IP_WINDOW"))) >= conf.get("IP_ATTEMPTS"):
        _lock(_key("ip-lock", ip), cooloff)
        _cache().delete(_key("ip", ip))
    _incr(_key("account", identifier), int(conf.get("ACCOUNT_WINDOW")))


def register_success(identifier: str, ip: str) -> None:
    """Clear this source's failures and remember the IP as trusted for the account.

    The account-wide counter is deliberately not reset: a legitimate login in the middle of a
    distributed attack must not give the attacker a fresh budget.
    """
    _cache().delete_many([_key("pair", identifier, ip), _key("pair-lock", identifier, ip)])
    _cache().set(_key("trusted", identifier, ip), True, timeout=int(conf.get("TRUSTED_IP_TTL")))


def is_trusted(identifier: str, ip: str) -> bool:
    return bool(_cache().get(_key("trusted", identifier, ip)))


def unlock(identifier: str, ip: str | None = None) -> None:
    """Helpdesk action: clear the account counter and, if given, one pair."""
    keys = [_key("account", identifier)]
    if ip is not None:
        keys += [_key("pair", identifier, ip), _key("pair-lock", identifier, ip)]
    _cache().delete_many(keys)
