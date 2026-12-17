"""Role- and object-based authorization with one rule per (role, action), deny by default.

A policy declares, for each role and action, a *scope*: a function ``user -> Q`` describing the
rows that role may act on (or ``ALL``). The same scope drives both

* list filtering   ``policy.filter(queryset, user, "view")``, and
* object checks    ``policy.allows(user, "change", obj)``  (``scope.filter(pk=obj.pk).exists()``),

so a list and a detail endpoint can never disagree on who may see a record. Anything not
declared - unknown role, unknown action, inactive or anonymous user, a scope that returns
``None`` because the user lacks the attribute it depends on - is denied.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from django.core.exceptions import PermissionDenied
from django.db.models import Model, Q, QuerySet
from django.http import Http404

from . import audit, conf

ALL = object()
"""Scope meaning "every row". Use sparingly: it is the opposite of least privilege."""

Scope = Callable[[object], "Q | object | None"]

VIEW, ADD, CHANGE, DELETE = "view", "add", "change", "delete"


def role_of(user) -> str | None:
    if user is None or not getattr(user, "is_authenticated", False) or not getattr(user, "is_active", False):
        return None
    return getattr(user, conf.get("ROLE_ATTRIBUTE"), None) or None


def same_value(field: str, attribute: str) -> Scope:
    """Scope ``field == user.<attribute>``, denying when the user's attribute is empty.

    The guard matters: ``filter(centre=None)`` matches every row *without* a centre, so a staff
    account created without a centre would otherwise see all unassigned records.
    """
    def scope(user):
        value = getattr(user, attribute, None)
        return None if value is None else Q(**{field: value})
    return scope


def both(*scopes: Scope) -> Scope:
    """Intersection of scopes; denied if any part is denied."""
    def scope(user):
        q = Q()
        for part in scopes:
            result = part(user)
            if result is None:
                return None
            if result is not ALL:
                q &= result
        return ALL if not q else q
    return scope


class AccessPolicy:
    """Subclass, set ``model`` and ``rules``; optionally ``audit_reads = True`` for sensitive records."""

    model: type[Model]
    rules: Mapping[str, Mapping[str, Scope]] = {}
    audit_reads = False

    def scope(self, user, action: str):
        role = role_of(user)
        if role is None:
            return None
        rule = self.rules.get(role, {}).get(action)
        return None if rule is None else rule(user)

    def can(self, user, action: str) -> bool:
        """Whether the role may perform ``action`` on at least some rows (e.g. may it create at all)."""
        return self.scope(user, action) is not None

    def filter(self, queryset: QuerySet, user, action: str = VIEW) -> QuerySet:
        scope = self.scope(user, action)
        if scope is None:
            return queryset.none()
        if scope is ALL:
            return queryset
        # Subquery instead of .filter(scope).distinct(): no duplicates from joins, annotations untouched.
        return queryset.filter(pk__in=self.model._default_manager.filter(scope).values("pk"))

    def allows(self, user, action: str, obj: Model) -> bool:
        scope = self.scope(user, action)
        if scope is None:
            return False
        if scope is ALL:
            return True
        return self.model._default_manager.filter(scope, pk=obj.pk).exists()

    def get_object(self, user, action: str, queryset: QuerySet | None = None, *, request=None, **lookup) -> Model:
        """For plain Django views: 404 if the record is outside what the user may see, 403 if it is
        visible but the action is not allowed. Denials and (optionally) reads are audited."""
        base = queryset if queryset is not None else self.model._default_manager.all()
        obj = self.filter(base, user, VIEW).filter(**lookup).first()
        if obj is None:
            raise Http404
        self.enforce(user, action, obj, request=request)
        return obj

    def enforce(self, user, action: str, obj: Model, *, request=None) -> None:
        if not self.allows(user, action, obj):
            audit.record(audit.Event.ACCESS_DENIED, audit.Outcome.DENIED, request=request, actor=user,
                         target=obj, action=action)
            raise PermissionDenied
        if action == VIEW and self.audit_reads:
            audit.record(audit.Event.DATA_ACCESS, audit.Outcome.SUCCESS, request=request, actor=user,
                         target=obj, action=action)
