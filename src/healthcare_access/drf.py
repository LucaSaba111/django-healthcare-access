"""Django REST framework integration for :class:`~healthcare_access.policy.AccessPolicy`.

Usage::

    class PatientViewSet(PolicyViewSetMixin, viewsets.ModelViewSet):
        access_policy = PatientPolicy()
        queryset = Patient.objects.all()
        policy_actions = {"history": "view"}   # every custom @action must be mapped

* the queryset is always narrowed to what the user may *view*: records outside it are a 404,
  so an id cannot be used to probe whether a record exists;
* a visible record the user may not change/delete is a 403, and the denial is audited;
* a custom ``@action`` that is not mapped in ``policy_actions`` is denied.
"""

from __future__ import annotations

from django.core.exceptions import PermissionDenied
from rest_framework.permissions import BasePermission

from . import audit
from .policy import ADD, CHANGE, DELETE, VIEW, AccessPolicy

DEFAULT_ACTIONS = {
    "list": VIEW, "retrieve": VIEW, "create": ADD,
    "update": CHANGE, "partial_update": CHANGE, "destroy": DELETE,
}


def policy_action(view) -> str | None:
    name = getattr(view, "action", None)
    mapping = {**DEFAULT_ACTIONS, **getattr(view, "policy_actions", {})}
    return mapping.get(name)


class PolicyPermission(BasePermission):
    def has_permission(self, request, view):
        user = request.user
        if not user or not user.is_authenticated:
            return False
        policy: AccessPolicy = view.access_policy
        action = policy_action(view)
        if action is not None and policy.can(user, action):
            return True
        audit.record(audit.Event.ACCESS_DENIED, audit.Outcome.DENIED, request=request,
                     resource=policy.model._meta.label_lower, action=action or f"unmapped:{view.action}")
        return False

    def has_object_permission(self, request, view, obj):
        # DRF does not re-run has_permission for every code path that calls get_object(), so the
        # object check stands on its own: authentication, role and scope are all evaluated again.
        policy: AccessPolicy = view.access_policy
        action = policy_action(view)
        if action is None or not request.user or not request.user.is_authenticated:
            return False
        try:
            policy.enforce(request.user, action, obj, request=request)
        except PermissionDenied:  # already audited by enforce()
            return False
        return True


class PolicyViewSetMixin:
    access_policy: AccessPolicy
    permission_classes = (PolicyPermission,)
    policy_actions: dict[str, str] = {}

    def get_queryset(self):
        return self.access_policy.filter(super().get_queryset(), self.request.user, VIEW)
