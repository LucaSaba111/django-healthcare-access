"""Consent history (GDPR art. 7) and the data-subject access report (art. 15).

Consent is never assumed: with no recorded event the answer is "no". Withdrawing is one call,
exactly like granting (art. 7(3)). Every change is a new row and an audit event.
"""

from __future__ import annotations

from django.db.models import Model

from . import audit, conf
from .models import AuditEvent, ConsentEvent

Source = ConsentEvent.Source


def _check_purpose(purpose: str) -> None:
    if purpose not in conf.get("CONSENT_PURPOSES"):
        raise ValueError(f"unknown consent purpose: {purpose!r}")


def _record(subject, purpose, granted, policy_version, source, recorded_by, evidence_ref, request):
    _check_purpose(purpose)
    if not policy_version:
        raise ValueError("policy_version is required: consent is given to a specific text")
    if source == Source.PAPER and recorded_by is None:
        raise ValueError("a paper consent must name the operator who registered it")
    event = ConsentEvent.objects.create(
        subject=subject, purpose=purpose, granted=granted, policy_version=policy_version,
        source=source, recorded_by=recorded_by, evidence_ref=evidence_ref,
    )
    audit.record(
        audit.Event.CONSENT_GRANTED if granted else audit.Event.CONSENT_WITHDRAWN,
        audit.Outcome.SUCCESS, request=request, actor=recorded_by or subject, target=subject,
        purpose=purpose, policy_version=policy_version, source=source,
    )
    return event


def grant(subject, purpose: str, policy_version: str, *, source: str = Source.ONLINE, recorded_by=None,
          evidence_ref: str = "", request=None) -> ConsentEvent:
    return _record(subject, purpose, True, policy_version, source, recorded_by, evidence_ref, request)


def withdraw(subject, purpose: str, policy_version: str, *, source: str = Source.ONLINE, recorded_by=None,
             evidence_ref: str = "", request=None) -> ConsentEvent:
    return _record(subject, purpose, False, policy_version, source, recorded_by, evidence_ref, request)


def current(subject, purpose: str) -> ConsentEvent | None:
    _check_purpose(purpose)
    return ConsentEvent.objects.filter(subject=subject, purpose=purpose).order_by("-recorded_at", "-id").first()


def has_consent(subject, purpose: str, policy_version: str | None = None) -> bool:
    """True only if the latest event is a grant (for ``policy_version``, when given). Deny by default."""
    latest = current(subject, purpose)
    if latest is None or not latest.granted:
        return False
    return policy_version is None or latest.policy_version == policy_version


def subject_access_report(subject, records: list[Model] = ()) -> dict:
    """Data for an access request: consent history and who accessed the subject's records.

    ``records`` are the objects holding the subject's data (e.g. their patient record). Accesses
    are reported by role and internal operator id; resolving ids to names is left to the caller,
    who decides what to disclose.
    """
    consents = [
        {"purpose": e.purpose, "granted": e.granted, "policy_version": e.policy_version,
         "source": e.source, "at": e.recorded_at.isoformat()}
        for e in ConsentEvent.objects.filter(subject=subject).order_by("recorded_at", "id")
    ]
    accesses = []
    for record in records:
        for event in audit.accesses_to(record).order_by("created_at", "id"):
            accesses.append({"record": f"{event.target_type}:{event.target_id}", "at": event.created_at.isoformat(),
                             "by_role": event.actor_role, "by_operator": event.actor_id})
    return {"consents": consents, "accesses": accesses}


__all__ = ["AuditEvent", "ConsentEvent", "Source", "current", "grant", "has_consent", "subject_access_report",
           "withdraw"]
