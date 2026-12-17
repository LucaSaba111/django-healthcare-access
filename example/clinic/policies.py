"""Who may do what. Every rule is listed here; anything not listed is denied.

| role      | patients                                   | appointments                                   |
|-----------|--------------------------------------------|------------------------------------------------|
| PATIENT   | view own record                            | view / cancel own                              |
| THERAPIST | view patients they treat, in their centre  | view / change assigned, in their centre        |
| DOCTOR    | view / change patients of their centre     | view centre; change only assigned              |
| STAFF     | view / add / change registry of the centre | everything within their centre                 |
| ADMIN     | nothing: manages accounts, not health data | view all (scheduling metadata only)            |
"""

from django.db.models import Q

from healthcare_access.policy import ADD, ALL, CHANGE, DELETE, VIEW, AccessPolicy, both, same_value

from .models import Appointment, Patient, User

in_my_centre = same_value("centre", "centre_id")


def own_record(user):
    return Q(user=user)


def treated_by_me(user):
    return Q(appointments__therapist=user)


def my_appointments(user):
    return Q(patient__user=user)


def assigned_to_me(user):
    return Q(therapist=user)


class PatientPolicy(AccessPolicy):
    model = Patient
    audit_reads = True
    rules = {
        User.Role.PATIENT: {VIEW: own_record},
        User.Role.THERAPIST: {VIEW: both(in_my_centre, treated_by_me)},
        User.Role.DOCTOR: {VIEW: in_my_centre, CHANGE: in_my_centre},
        User.Role.STAFF: {VIEW: in_my_centre, ADD: in_my_centre, CHANGE: in_my_centre},
    }


class AppointmentPolicy(AccessPolicy):
    model = Appointment
    rules = {
        User.Role.PATIENT: {VIEW: my_appointments, "cancel": my_appointments},
        User.Role.THERAPIST: {VIEW: both(in_my_centre, assigned_to_me), CHANGE: both(in_my_centre, assigned_to_me)},
        User.Role.DOCTOR: {VIEW: in_my_centre, CHANGE: both(in_my_centre, assigned_to_me)},
        User.Role.STAFF: {VIEW: in_my_centre, ADD: in_my_centre, CHANGE: in_my_centre, DELETE: in_my_centre,
                          "cancel": in_my_centre},
        User.Role.ADMIN: {VIEW: lambda user: ALL},
    }
