"""Security audit trail: one function to record events, plus the Django auth signal hooks."""

from __future__ import annotations

import json
import logging

from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from . import conf
from .models import AuditEvent
from .net import UNKNOWN_IP, client_ip
from .privacy import clean, pseudonym

logger = logging.getLogger("healthcare_access.audit")

Event = AuditEvent.Event
Outcome = AuditEvent.Outcome

# Set by the authentication backend so the failure is recorded once, with its reason.
FAILURE_REASON_ATTR = "_healthcare_access_failure_reason"


def role_of(user) -> str:
    if user is None or not getattr(user, "is_authenticated", False):
        return ""
    return clean(getattr(user, conf.get("ROLE_ATTRIBUTE"), "") or "", 32)


def target_of(obj) -> tuple[str, str]:
    return obj._meta.label_lower, str(obj.pk)


def _detail(values: dict) -> dict:
    out = {}
    for key, value in values.items():
        if isinstance(value, bool | int) or value is None:
            out[clean(key, 40)] = value
        else:
            out[clean(key, 40)] = clean(value)
    return out


def record(event: str, outcome: str, *, request=None, actor=None, subject: str | None = None, target=None,
           **detail) -> AuditEvent:
    """Store an audit event and mirror it to the ``healthcare_access.audit`` logger as JSON.

    ``subject`` is a login identifier and is stored only as a keyed pseudonym. ``detail`` values
    are sanitised; never pass names, health data or credentials here.
    """
    if actor is None and request is not None:
        actor = getattr(request, "user", None)
    authenticated = actor is not None and getattr(actor, "is_authenticated", False)
    ip = client_ip(request) if request is not None and conf.get("AUDIT_STORE_IP") else None
    target_type, target_id = target_of(target) if target is not None else ("", "")
    entry = AuditEvent.objects.create(
        event=event,
        outcome=outcome,
        actor_id=str(actor.pk) if authenticated else "",
        actor_role=role_of(actor) if authenticated else "",
        subject_ref=pseudonym(subject) if subject else "",
        target_type=target_type,
        target_id=target_id,
        ip=None if ip in (None, UNKNOWN_IP) else ip,
        detail=_detail(detail),
    )
    logger.info(json.dumps({
        "event": entry.event, "outcome": entry.outcome, "at": entry.created_at.isoformat(),
        "actor": entry.actor_id, "role": entry.actor_role, "subject": entry.subject_ref,
        "target": f"{target_type}:{target_id}" if target_type else "", "ip": entry.ip, "detail": entry.detail,
    }, default=str))
    return entry


def accesses_to(obj):
    """Who accessed this record and when: the basis for answering a data subject's request."""
    target_type, target_id = target_of(obj)
    return AuditEvent.objects.filter(event=Event.DATA_ACCESS, target_type=target_type, target_id=target_id)


@receiver(user_logged_in, dispatch_uid="healthcare_access.audit.login")
def _on_login(sender, request, user, **kwargs):
    record(Event.LOGIN_SUCCESS, Outcome.SUCCESS, request=request, actor=user)


@receiver(user_logged_out, dispatch_uid="healthcare_access.audit.logout")
def _on_logout(sender, request, user, **kwargs):
    if user is not None:
        record(Event.LOGOUT, Outcome.SUCCESS, request=request, actor=user)


@receiver(user_login_failed, dispatch_uid="healthcare_access.audit.login_failed")
def _on_login_failed(sender, credentials, request=None, **kwargs):
    # Django masks the password in ``credentials``; the identifier is stored only as a pseudonym.
    identifier = next((str(v) for k, v in credentials.items() if k != "password" and v), "")
    reason = getattr(request, FAILURE_REASON_ATTR, "invalid_credentials") if request is not None else "unknown"
    record(Event.LOGIN_FAILURE, Outcome.FAILURE, request=request, actor=None, subject=identifier or None,
           reason=reason)
