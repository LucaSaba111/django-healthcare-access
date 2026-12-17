"""Minimal JSON endpoints: login, logout, session status and keep-alive."""

from __future__ import annotations

import json

from django.contrib.auth import authenticate, login, logout
from django.http import JsonResponse
from django.views.decorators.http import require_GET, require_POST

from .sessions import remaining

# One message for every failure: wrong password, unknown user, inactive account, lockout.
LOGIN_FAILED = "Credenziali non valide o accesso temporaneamente sospeso."


def _payload(request) -> dict:
    if request.content_type == "application/json":
        try:
            data = json.loads(request.body or b"{}")
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}
    return request.POST


@require_POST
def login_view(request):
    data = _payload(request)
    username, password = data.get("username"), data.get("password")
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        return JsonResponse({"detail": LOGIN_FAILED}, status=401)
    user = authenticate(request, username=username, password=password)
    if user is None:
        return JsonResponse({"detail": LOGIN_FAILED}, status=401)
    login(request, user)  # new session key (no fixation) and a new CSRF token
    return JsonResponse({"detail": "ok"})


@require_POST
def logout_view(request):
    """POST only: a GET logout can be triggered cross-site by an <img> tag."""
    logout(request)
    return JsonResponse({"detail": "ok"})


@require_GET
def session_status(request):
    """Remaining time, for a client-side countdown. Listed in SESSION_PASSIVE_PATHS: polling it is not activity."""
    if not request.user.is_authenticated:
        return JsonResponse({"detail": "session_expired"}, status=401)
    return JsonResponse(remaining(request.session))


@require_POST
def session_keepalive(request):
    """Explicit "stay signed in": a POST (CSRF-protected), so it cannot be triggered cross-site."""
    if not request.user.is_authenticated:
        return JsonResponse({"detail": "session_expired"}, status=401)
    return JsonResponse(remaining(request.session))
