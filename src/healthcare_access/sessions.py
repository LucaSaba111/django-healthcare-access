"""Server-side idle and absolute session timeouts.

The browser is not trusted to end a session: a client-side timer can be paused, removed or
simply never loaded (API clients). This middleware enforces both limits on every request:

* idle timeout     - no user activity for ``SESSION_IDLE_TIMEOUT`` seconds;
* absolute timeout - ``SESSION_ABSOLUTE_TIMEOUT`` seconds after login, whatever the activity,
                     so a stolen session cookie cannot be kept alive indefinitely.

Requests to ``SESSION_PASSIVE_PATHS`` (for example the status endpoint a page polls to show a
countdown) are checked but do not count as activity.
"""

from __future__ import annotations

import time
from urllib.parse import urlencode

from django.conf import settings
from django.contrib.auth.models import AnonymousUser
from django.contrib.auth.signals import user_logged_in
from django.dispatch import receiver
from django.http import HttpResponseRedirect, JsonResponse

from . import audit, conf

AUTH_AT = "_ha_auth_at"
LAST_SEEN = "_ha_last_seen"
TOUCH_GRANULARITY = 30  # seconds: avoid a session write on every single request


def _now() -> float:
    return time.time()


@receiver(user_logged_in, dispatch_uid="healthcare_access.sessions.login")
def _stamp_login(sender, request, user, **kwargs):
    if request is not None and hasattr(request, "session"):
        now = _now()
        request.session[AUTH_AT] = now
        request.session[LAST_SEEN] = now


def remaining(session) -> dict[str, int]:
    now = _now()
    auth_at = session.get(AUTH_AT, now)
    last_seen = session.get(LAST_SEEN, now)
    return {
        "idle_remaining": max(0, int(last_seen + conf.get("SESSION_IDLE_TIMEOUT") - now)),
        "absolute_remaining": max(0, int(auth_at + conf.get("SESSION_ABSOLUTE_TIMEOUT") - now)),
    }


def _wants_json(request) -> bool:
    accept = request.headers.get("Accept", "")
    return "application/json" in accept or request.headers.get("X-Requested-With") == "XMLHttpRequest"


class SessionTimeoutMiddleware:
    """Place after ``AuthenticationMiddleware``."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            expired = self._check(request)
            if expired:
                audit.record(audit.Event.SESSION_EXPIRED, audit.Outcome.SUCCESS, request=request, actor=user,
                             reason=expired)
                # Server-side invalidation. Not logout(): that would also log a user-initiated LOGOUT.
                request.session.flush()
                request.user = AnonymousUser()
                return self._expired_response(request)
        return self.get_response(request)

    def _check(self, request) -> str:
        session = request.session
        now = _now()
        auth_at = session.setdefault(AUTH_AT, now)  # sessions created before the middleware was installed
        last_seen = session.get(LAST_SEEN, now)
        if now - auth_at > conf.get("SESSION_ABSOLUTE_TIMEOUT"):
            return "absolute"
        if now - last_seen > conf.get("SESSION_IDLE_TIMEOUT"):
            return "idle"
        passive = request.path in tuple(conf.get("SESSION_PASSIVE_PATHS"))
        if not passive and (LAST_SEEN not in session or now - last_seen >= TOUCH_GRANULARITY):
            session[LAST_SEEN] = now
        return ""

    @staticmethod
    def _expired_response(request):
        if _wants_json(request):
            return JsonResponse({"detail": "session_expired"}, status=401)
        # Only the local path goes into ?next=, never a host: no open redirect.
        return HttpResponseRedirect(f"{settings.LOGIN_URL}?{urlencode({'next': request.path})}")
