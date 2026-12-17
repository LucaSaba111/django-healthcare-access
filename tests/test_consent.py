"""Consent history and the data-subject access report."""

import pytest
from django.db.models import ProtectedError

from healthcare_access import consent
from healthcare_access.models import AppendOnlyError, AuditEvent, ConsentEvent


def test_no_record_means_no_consent(world):
    """The original created a 'given' consent for every new user automatically."""
    assert not consent.has_consent(world.patient_a, "HEALTH_DATA")
    assert ConsentEvent.objects.count() == 0


def test_latest_event_wins(world):
    consent.grant(world.patient_a, "HEALTH_DATA", "2026-01")
    assert consent.has_consent(world.patient_a, "HEALTH_DATA")
    consent.withdraw(world.patient_a, "HEALTH_DATA", "2026-01")
    assert not consent.has_consent(world.patient_a, "HEALTH_DATA")
    consent.grant(world.patient_a, "HEALTH_DATA", "2026-01")
    assert consent.has_consent(world.patient_a, "HEALTH_DATA")
    assert ConsentEvent.objects.filter(subject=world.patient_a).count() == 3  # nothing overwritten


def test_new_policy_version_requires_new_consent(world):
    consent.grant(world.patient_a, "PRIVACY", "2026-01")
    assert consent.has_consent(world.patient_a, "PRIVACY", "2026-01")
    assert not consent.has_consent(world.patient_a, "PRIVACY", "2026-06")


def test_purposes_are_independent(world):
    consent.grant(world.patient_a, "PRIVACY", "2026-01")
    assert not consent.has_consent(world.patient_a, "HEALTH_DATA")


def test_unknown_purpose_is_rejected(world):
    with pytest.raises(ValueError, match="unknown consent purpose"):
        consent.grant(world.patient_a, "HEALT_DATA", "2026-01")  # typo must not create a new purpose


def test_paper_consent_needs_the_operator(world):
    with pytest.raises(ValueError, match="operator"):
        consent.grant(world.patient_a, "HEALTH_DATA", "2026-01", source=consent.Source.PAPER)
    event = consent.grant(world.patient_a, "HEALTH_DATA", "2026-01", source=consent.Source.PAPER,
                          recorded_by=world.staff_a, evidence_ref="MODULO-DEMO-0001")
    audited = AuditEvent.objects.get(event=AuditEvent.Event.CONSENT_GRANTED)
    assert audited.actor_id == str(world.staff_a.pk)
    assert audited.target_id == str(world.patient_a.pk)
    assert event.evidence_ref == "MODULO-DEMO-0001"


def test_consent_history_is_append_only_and_protected(world):
    event = consent.grant(world.patient_a, "TERMS", "2026-01")
    event.granted = False
    with pytest.raises(AppendOnlyError):
        event.save()
    with pytest.raises(AppendOnlyError):
        ConsentEvent.objects.all().delete()
    with pytest.raises(ProtectedError):
        world.patient_a.delete()  # deleting the user must not silently delete the proof


def test_subject_access_report(world, as_user):
    consent.grant(world.patient_a, "HEALTH_DATA", "2026-01")
    as_user(world.therapist_a).get(f"/api/patients/{world.pa1.pk}/")
    as_user(world.doctor_a).get(f"/api/patients/{world.pa1.pk}/")
    as_user(world.doctor_a).get(f"/api/patients/{world.pa2.pk}/")  # someone else's record

    report = consent.subject_access_report(world.patient_a, records=[world.pa1])
    assert [(c["purpose"], c["granted"]) for c in report["consents"]] == [("HEALTH_DATA", True)]
    assert [(a["by_role"], a["by_operator"]) for a in report["accesses"]] == [
        ("THERAPIST", str(world.therapist_a.pk)),
        ("DOCTOR", str(world.doctor_a.pk)),
    ]
