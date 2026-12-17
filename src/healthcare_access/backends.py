"""Authentication backend with lockout and uniform behaviour for every failure path."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.contrib.auth.hashers import make_password

from . import lockout
from .audit import FAILURE_REASON_ATTR
from .net import client_ip


def _burn_hash(password: str) -> None:
    """Spend the time of one password hash, so a failure takes as long as a real check."""
    make_password(password)


def _mark(request, reason: str) -> None:
    if request is not None:
        setattr(request, FAILURE_REASON_ATTR, reason)


class LockoutModelBackend(ModelBackend):
    """Drop-in replacement for ``ModelBackend``.

    * every attempt costs exactly one password hash: unknown user, wrong password, inactive user,
      user without a usable password and locked attempt are indistinguishable by timing;
    * usernames are matched case-insensitively, but an ambiguous match never picks "the first one";
    * a locked attempt is refused even with the right password, without telling the client why.
    """

    def authenticate(self, request, username=None, password=None, **kwargs):
        user_model = get_user_model()
        if username is None:
            username = kwargs.get(user_model.USERNAME_FIELD)
        if not username or password is None:
            return None
        ip = client_ip(request)

        decision = lockout.check(username, ip)
        if not decision.allowed:
            _burn_hash(password)
            _mark(request, decision.reason)
            return None

        user = self._find(username)
        if user is None or not user.has_usable_password():
            _burn_hash(password)
            ok = False
        else:
            ok = user.check_password(password) and self.user_can_authenticate(user)

        if ok:
            lockout.register_success(username, ip)
            return user
        lockout.register_failure(username, ip)
        _mark(request, "invalid_credentials")
        return None

    @staticmethod
    def _find(username: str):
        user_model = get_user_model()
        manager = user_model._default_manager
        field = user_model.USERNAME_FIELD
        exact = manager.filter(**{field: username}).first()
        if exact is not None:
            return exact
        matches = list(manager.filter(**{f"{field}__iexact": username})[:2])
        return matches[0] if len(matches) == 1 else None
