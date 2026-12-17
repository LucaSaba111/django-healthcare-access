"""Authorization matrix per role, list/detail consistency and deny-by-default."""

import pytest

from example.clinic.models import Appointment, Patient
from example.clinic.policies import AppointmentPolicy, PatientPolicy
from healthcare_access.policy import ALL, AccessPolicy, both, same_value

APPOINTMENTS_VISIBLE = {
    "patient_a": {"ap1"},
    "patient_a2": {"ap2", "ap3"},
    "therapist_a": {"ap1"},  # not apx: it belongs to another centre
    "therapist_a2": {"ap2"},
    "therapist_b": {"apb"},
    "doctor_a": {"ap1", "ap2", "ap3"},
    "staff_a": {"ap1", "ap2", "ap3"},
    "staff_b": {"apb", "apx"},
    "admin": {"ap1", "ap2", "ap3", "apb", "apx"},
    "staff_no_centre": set(),
    "no_role": set(),
}

APPOINTMENTS_CHANGEABLE = {
    "patient_a": set(),
    "therapist_a": {"ap1"},
    "doctor_a": {"ap3"},  # sees the whole centre, edits only what is assigned to them
    "staff_a": {"ap1", "ap2", "ap3"},
    "admin": set(),
}

PATIENTS_VISIBLE = {
    "patient_a": {"pa1"},
    "patient_a2": {"pa2"},
    "therapist_a": {"pa1"},  # not pb, despite an appointment with them in another centre
    "therapist_a2": {"pa2"},
    "therapist_b": {"pb"},
    "doctor_a": {"pa1", "pa2"},
    "staff_a": {"pa1", "pa2"},
    "staff_b": {"pb"},
    "admin": set(),  # administers accounts, does not read health records
    "staff_no_centre": set(),
    "no_role": set(),
}

APPOINTMENT_NAMES = ("ap1", "ap2", "ap3", "apb", "apx")
PATIENT_NAMES = ("pa1", "pa2", "pb")


def _names(world, objects, names):
    by_pk = {getattr(world, n).pk: n for n in names}
    return {by_pk[o.pk] for o in objects}


@pytest.mark.parametrize(("who", "expected"), APPOINTMENTS_VISIBLE.items())
def test_appointment_view_matrix(world, who, expected):
    visible = AppointmentPolicy().filter(Appointment.objects.all(), getattr(world, who), "view")
    assert _names(world, visible, APPOINTMENT_NAMES) == expected


@pytest.mark.parametrize(("who", "expected"), APPOINTMENTS_CHANGEABLE.items())
def test_appointment_change_matrix(world, who, expected):
    changeable = AppointmentPolicy().filter(Appointment.objects.all(), getattr(world, who), "change")
    assert _names(world, changeable, APPOINTMENT_NAMES) == expected


@pytest.mark.parametrize(("who", "expected"), PATIENTS_VISIBLE.items())
def test_patient_view_matrix(world, who, expected):
    visible = PatientPolicy().filter(Patient.objects.all(), getattr(world, who), "view")
    assert _names(world, visible, PATIENT_NAMES) == expected


@pytest.mark.parametrize("who", APPOINTMENTS_VISIBLE)
def test_list_and_detail_never_disagree(world, who):
    """The original code had three different rules for "may see this patient"; here there is one."""
    user = getattr(world, who)
    for policy, names in ((AppointmentPolicy(), APPOINTMENT_NAMES), (PatientPolicy(), PATIENT_NAMES)):
        for action in ("view", "add", "change", "delete", "cancel"):
            listed = {o.pk for o in policy.filter(policy.model.objects.all(), user, action)}
            for name in names:
                obj = getattr(world, name)
                assert policy.allows(user, action, obj) == (obj.pk in listed), (who, action, name)


def test_inactive_user_gets_nothing(world):
    world.staff_a.is_active = False
    world.staff_a.save()
    assert not AppointmentPolicy().filter(Appointment.objects.all(), world.staff_a).exists()
    assert not AppointmentPolicy().allows(world.staff_a, "view", world.ap1)


def test_anonymous_and_none_get_nothing(world):
    from django.contrib.auth.models import AnonymousUser

    for user in (AnonymousUser(), None):
        assert not AppointmentPolicy().filter(Appointment.objects.all(), user).exists()
        assert not AppointmentPolicy().can(user, "view")


def test_unknown_role_and_unknown_action_are_denied(world):
    world.staff_a.role = "SUPERVISOR"  # not in the policy
    assert not AppointmentPolicy().can(world.staff_a, "view")
    assert not AppointmentPolicy().can(world.staff_b, "approve")


def test_same_value_denies_when_attribute_is_missing(world):
    """filter(centre=None) would match every row without a centre: the helper must deny instead."""
    assert same_value("centre", "centre_id")(world.staff_no_centre) is None
    assert both(same_value("centre", "centre_id"), lambda u: ALL)(world.staff_no_centre) is None


def test_empty_policy_denies_everything(world):
    class Nothing(AccessPolicy):
        model = Appointment

    assert not Nothing().filter(Appointment.objects.all(), world.admin).exists()


def test_filter_does_not_duplicate_rows_through_joins(world):
    # a second appointment with the same patient: a naive join would list the patient twice
    Appointment.objects.create(patient=world.pa2, therapist=world.therapist_a2, centre=world.centre_a,
                               starts_at=world.ap2.starts_at)
    visible = PatientPolicy().filter(Patient.objects.all(), world.therapist_a2)
    assert visible.count() == 1
