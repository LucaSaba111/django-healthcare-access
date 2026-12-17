"""Append-only records: security audit trail and consent history."""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone


class AppendOnlyError(Exception):
    """Raised when code tries to modify or delete an append-only record."""


class AppendOnlyQuerySet(models.QuerySet):
    def update(self, **kwargs):
        raise AppendOnlyError(f"{self.model.__name__} records cannot be updated")

    def delete(self):
        raise AppendOnlyError(f"{self.model.__name__} records cannot be deleted")


class AppendOnlyModel(models.Model):
    """Rows can be inserted, never changed through the ORM.

    This is an application-level guard: it stops bugs and careless code, not a DBA. Real tamper
    resistance needs database grants (INSERT/SELECT only) or shipping events to a write-once store.
    """

    objects = AppendOnlyQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AppendOnlyError(f"{type(self).__name__} records cannot be updated")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AppendOnlyError(f"{type(self).__name__} records cannot be deleted")


class AuditEvent(AppendOnlyModel):
    """Who did what, to which resource, when, from where, with what outcome.

    The actor is stored as a plain id (not a foreign key) so the trail survives user deletion and
    can never be removed by a cascade. No names, credentials or free text from the request.
    """

    class Event(models.TextChoices):
        LOGIN_SUCCESS = "LOGIN_SUCCESS"
        LOGIN_FAILURE = "LOGIN_FAILURE"
        LOGOUT = "LOGOUT"
        SESSION_EXPIRED = "SESSION_EXPIRED"
        ACCESS_DENIED = "ACCESS_DENIED"
        DATA_ACCESS = "DATA_ACCESS"
        CONSENT_GRANTED = "CONSENT_GRANTED"
        CONSENT_WITHDRAWN = "CONSENT_WITHDRAWN"
        AUDIT_PURGED = "AUDIT_PURGED"

    class Outcome(models.TextChoices):
        SUCCESS = "success"
        FAILURE = "failure"
        DENIED = "denied"

    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    event = models.CharField(max_length=40, choices=Event.choices)
    outcome = models.CharField(max_length=10, choices=Outcome.choices)
    actor_id = models.CharField(max_length=64, blank=True)
    actor_role = models.CharField(max_length=32, blank=True)
    subject_ref = models.CharField(max_length=64, blank=True, help_text="Keyed pseudonym of a login identifier")
    target_type = models.CharField(max_length=100, blank=True)
    target_id = models.CharField(max_length=64, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    detail = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [models.Index(fields=["target_type", "target_id"]), models.Index(fields=["actor_id"])]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M:%S} {self.event} {self.outcome}"

    @classmethod
    def purge_older_than(cls, cutoff) -> int:
        """Retention: the only sanctioned way to delete events. The purge itself is audited."""
        from . import audit

        stale = cls.objects.filter(created_at__lt=cutoff)
        deleted, _ = models.QuerySet.delete(stale)
        audit.record(cls.Event.AUDIT_PURGED, cls.Outcome.SUCCESS, deleted=deleted, cutoff=cutoff.isoformat())
        return deleted


class ConsentEvent(AppendOnlyModel):
    """One grant or withdrawal. The current state is the latest event per purpose.

    ``on_delete=PROTECT``: deleting a user must not silently destroy the proof of consent
    (GDPR art. 7(1)); erasure has to be a deliberate, documented process.
    """

    class Source(models.TextChoices):
        ONLINE = "ONLINE"
        PAPER = "PAPER"  # signed form, registered by an operator
        API = "API"

    subject = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="consent_events")
    purpose = models.CharField(max_length=64)
    granted = models.BooleanField()
    policy_version = models.CharField(max_length=32)
    source = models.CharField(max_length=10, choices=Source.choices)
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    evidence_ref = models.CharField(max_length=100, blank=True, help_text="Reference to the signed form, if any")
    recorded_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-recorded_at", "-id"]
        indexes = [models.Index(fields=["subject", "purpose", "recorded_at"])]

    def __str__(self):
        state = "granted" if self.granted else "withdrawn"
        return f"{self.purpose} {state} (v{self.policy_version})"
