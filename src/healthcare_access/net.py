"""Client IP resolution that cannot be spoofed with a forged X-Forwarded-For header."""

from __future__ import annotations

import ipaddress

from . import conf

UNKNOWN_IP = "unknown"


def _valid(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def client_ip(request) -> str:
    """Return the client address as seen by the first trusted hop.

    ``X-Forwarded-For`` is a list the client can prepend anything to: only the entries appended
    by our own proxies are trustworthy. With ``TRUSTED_PROXY_COUNT = n`` the client is the n-th
    entry from the right; with 0 (no proxy) the header is ignored and ``REMOTE_ADDR`` is used.
    """
    if request is None:
        return UNKNOWN_IP
    remote = _valid(request.META.get("REMOTE_ADDR", "")) or UNKNOWN_IP
    proxies = int(conf.get("TRUSTED_PROXY_COUNT"))
    if proxies <= 0:
        return remote
    hops = [h for h in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",") if h.strip()]
    if len(hops) < proxies:
        return remote
    return _valid(hops[-proxies]) or remote
