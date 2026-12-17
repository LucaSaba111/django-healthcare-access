"""Audit trail: right events, no sensitive data, cannot be rewritten."""

import datetime as dt
import logging

import pytest
from django.utils import timezone

from healthcare_access import audit
from healthcare_access.models import AppendOnlyError, AuditEvent
from healthcare_access.privacy import pseudonym

from .conftest import IP_1, PW


def login(api, username, password):
    return api.post("/auth/login/", {"username": username, "password": password}, format="json", REMOTE_ADDR=IP_1)


def test_login_logout_and_failure_events(world, api):
    login(api, "medico.nord", "wrong-password")
    login(api, "medico.nord", PW)
    api.post("/auth/logout/", REMOTE_ADDR=IP_1)
    events = list(AuditEvent.objects.order_by("id").values_list("event", "outcome", "actor_id"))
    doctor = str(world.doctor_a.pk)
    assert events == [
        ("LOGIN_FAILURE", "failure", ""),
        ("LOGIN_SUCCESS", "success", doctor),
        ("LOGOUT", "success", doctor),
    ]
    failure = AuditEvent.objects.get(event="LOGIN_FAILURE")
    assert failure.ip == IP_1
    assert failure.subject_ref == pseudonym("medico.nord")
    assert failure.detail == {"reason": "invalid_credentials"}


def test_lockout_reason_is_recorded_once(world, api):
    for _ in range(4):
        login(api, "medico.nord", "wrong-password")
    reasons = list(AuditEvent.objects.order_by("id").values_list("detail__reason", flat=True))
    assert reasons == ["invalid_credentials"] * 3 + ["locked"]


def test_no_credentials_or_identifiers_in_storage_or_logs(world, api, caplog):
    caplog.set_level(logging.INFO, logger="healthcare_access.audit")
    login(api, "medico.nord", "wrong-password")
    login(api, "medico.nord", PW)  # typed in the wrong field: happens, and must not be logged
    login(api, PW, "something")
    stored = " ".join(str(row) for row in AuditEvent.objects.values())
    for secret in ("wrong-password", PW, "medico.nord", "something"):
        assert secret not in stored
        assert secret not in caplog.text


def test_untrusted_detail_cannot_forge_log_lines(world, caplog):
    caplog.set_level(logging.INFO, logger="healthcare_access.audit")
    event = audit.record(audit.Event.ACCESS_DENIED, audit.Outcome.DENIED, action="view\nFAKE LOGIN_SUCCESS admin")
    assert "\n" not in event.detail["action"]
    assert len(caplog.records) == 1 and "\n" not in caplog.records[0].getMessage()


def test_pseudonym_is_stable_case_insensitive_and_keyed(settings):
    assert pseudonym("Medico.Nord") == pseudonym("medico.nord")
    before = pseudonym("medico.nord")
    settings.HEALTHCARE_ACCESS = {**settings.HEALTHCARE_ACCESS, "PSEUDONYM_KEY": "another-example-key"}
    assert pseudonym("medico.nord") != before


def test_ip_storage_can_be_disabled(world, api, settings):
    settings.HEALTHCARE_ACCESS = {**settings.HEALTHCARE_ACCESS, "AUDIT_STORE_IP": False}
    login(api, "medico.nord", "wrong-password")
    assert AuditEvent.objects.get().ip is None


def test_events_cannot_be_changed_or_deleted(world):
    event = audit.record(audit.Event.LOGOUT, audit.Outcome.SUCCESS, actor=world.staff_a)
    event.outcome = "failure"
    with pytest.raises(AppendOnlyError):
        event.save()
    with pytest.raises(AppendOnlyError):
        event.delete()
    with pytest.raises(AppendOnlyError):
        AuditEvent.objects.all().update(outcome="failure")
    with pytest.raises(AppendOnlyError):
        AuditEvent.objects.all().delete()
    assert AuditEvent.objects.get(pk=event.pk).outcome == "success"


def test_audit_survives_user_deletion(world):
    actor_id = str(world.no_role.pk)
    audit.record(audit.Event.LOGOUT, audit.Outcome.SUCCESS, actor=world.no_role)
    world.no_role.delete()
    assert AuditEvent.objects.filter(actor_id=actor_id).exists()  # no foreign key, no cascade


def test_retention_purge_is_the_only_delete_and_is_audited(world):
    old = audit.record(audit.Event.LOGOUT, audit.Outcome.SUCCESS, actor=world.staff_a)
    AuditEvent.objects.create(event="LOGOUT", outcome="success", created_at=timezone.now() - dt.timedelta(days=400))
    deleted = AuditEvent.purge_older_than(timezone.now() - dt.timedelta(days=365))
    assert deleted == 1
    assert AuditEvent.objects.filter(pk=old.pk).exists()
    assert AuditEvent.objects.filter(event="AUDIT_PURGED", detail__deleted=1).exists()


def test_admin_is_read_only(world, rf):
    from django.contrib.admin.sites import site

    request = rf.get("/")
    request.user = world.admin
    model_admin = site._registry[AuditEvent]
    assert not model_admin.has_add_permission(request)
    assert not model_admin.has_change_permission(request)
    assert not model_admin.has_delete_permission(request)
