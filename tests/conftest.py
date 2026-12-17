"""A small two-centre clinic with one user per role. All data is invented."""

from __future__ import annotations

import datetime as dt
from types import SimpleNamespace

import pytest
from django.core.cache import cache
from django.utils import timezone
from rest_framework.test import APIClient

from example.clinic.models import Appointment, Centre, Patient, User
from example.hashers import CountingHasher

PW = "correct-horse-battery-staple"
# Addresses from the documentation ranges (RFC 5737): never routable, never real clients.
IP_1, IP_2, IP_3 = "192.0.2.10", "198.51.100.20", "203.0.113.30"


@pytest.fixture(autouse=True)
def _clean_state():
    cache.clear()
    CountingHasher.calls = 0
    yield
    cache.clear()


def _user(username, role, centre=None, **extra):
    return User.objects.create_user(username=username, password=PW, role=role, centre=centre, **extra)


@pytest.fixture
def world(db):
    a = Centre.objects.create(name="Centro Demo Nord")
    b = Centre.objects.create(name="Centro Demo Sud")
    w = SimpleNamespace(centre_a=a, centre_b=b)

    w.patient_a = _user("paziente.uno", User.Role.PATIENT, a)
    w.patient_a2 = _user("paziente.due", User.Role.PATIENT, a)
    w.therapist_a = _user("terapista.nord", User.Role.THERAPIST, a)
    w.therapist_a2 = _user("terapista.nord2", User.Role.THERAPIST, a)
    w.therapist_b = _user("terapista.sud", User.Role.THERAPIST, b)
    w.doctor_a = _user("medico.nord", User.Role.DOCTOR, a)
    w.staff_a = _user("segreteria.nord", User.Role.STAFF, a)
    w.staff_b = _user("segreteria.sud", User.Role.STAFF, b)
    w.admin = _user("amministratore", User.Role.ADMIN)
    w.staff_no_centre = _user("segreteria.senzacentro", User.Role.STAFF)
    w.no_role = _user("senza.ruolo", "")

    w.pa1 = Patient.objects.create(user=w.patient_a, centre=a, fiscal_code="DEMO-CF-0001", clinical_notes="note A1")
    w.pa2 = Patient.objects.create(user=w.patient_a2, centre=a, fiscal_code="DEMO-CF-0002", clinical_notes="note A2")
    w.pb = Patient.objects.create(centre=b, fiscal_code="DEMO-CF-0003", clinical_notes="note B")

    start = timezone.now() + dt.timedelta(days=1)

    def appt(patient, therapist, centre):
        return Appointment.objects.create(patient=patient, therapist=therapist, centre=centre, starts_at=start)

    w.ap1 = appt(w.pa1, w.therapist_a, a)
    w.ap2 = appt(w.pa2, w.therapist_a2, a)
    w.ap3 = appt(w.pa2, w.doctor_a, a)
    w.apb = appt(w.pb, w.therapist_b, b)
    # therapist_a once worked in centre B: that history must not open centre B's records to them now
    w.apx = appt(w.pb, w.therapist_a, b)
    return w


@pytest.fixture
def api():
    return APIClient()


@pytest.fixture
def as_user(api):
    def login(user):
        api.force_login(user)
        return api
    return login
