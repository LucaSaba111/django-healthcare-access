"""The policies enforced through the REST API: status codes, payload IDOR, audit of reads and denials."""

from healthcare_access.models import AuditEvent

from example.clinic.models import Appointment, Patient


def test_anonymous_is_rejected(world, api):
    assert api.get("/api/appointments/").status_code in (401, 403)
    assert api.get(f"/api/patients/{world.pa1.pk}/").status_code in (401, 403)


def test_list_is_scoped(world, as_user):
    response = as_user(world.therapist_a).get("/api/appointments/")
    assert response.status_code == 200
    assert [a["id"] for a in response.json()] == [world.ap1.pk]


def test_out_of_scope_record_is_404_not_403(world, as_user):
    """A 403 would confirm the record exists: ids must not be probeable."""
    client = as_user(world.patient_a)
    assert client.get(f"/api/appointments/{world.ap2.pk}/").status_code == 404
    assert client.get("/api/appointments/999999/").status_code == 404


def test_visible_but_not_changeable_is_403_and_audited(world, as_user):
    client = as_user(world.doctor_a)
    response = client.patch(f"/api/appointments/{world.ap1.pk}/", {"status": "CANCELLED"}, format="json")
    assert response.status_code == 403
    denied = AuditEvent.objects.get(event=AuditEvent.Event.ACCESS_DENIED)
    assert (denied.actor_id, denied.actor_role) == (str(world.doctor_a.pk), "DOCTOR")
    assert (denied.target_type, denied.target_id) == ("clinic.appointment", str(world.ap1.pk))
    assert denied.detail["action"] == "change"


def test_role_without_the_action_is_403(world, as_user):
    response = as_user(world.patient_a).delete(f"/api/appointments/{world.ap1.pk}/")
    assert response.status_code == 403
    assert Appointment.objects.filter(pk=world.ap1.pk).exists()


def test_custom_action_needs_its_own_rule(world, as_user):
    assert as_user(world.patient_a).post(f"/api/appointments/{world.ap1.pk}/cancel/").status_code == 200
    world.ap1.refresh_from_db()
    assert world.ap1.status == Appointment.Status.CANCELLED
    # therapists may change their appointments, but "cancel" is a separate rule they do not have
    assert as_user(world.therapist_a2).post(f"/api/appointments/{world.ap2.pk}/cancel/").status_code == 403


def test_unmapped_custom_action_is_denied_by_default(world, as_user):
    assert as_user(world.admin).get("/api/appointments/export/").status_code == 403
    assert AuditEvent.objects.filter(event=AuditEvent.Event.ACCESS_DENIED, detail__action="unmapped:export").exists()


def test_create_takes_centre_from_account_not_payload(world, as_user):
    payload = {"patient": world.pa1.pk, "therapist": world.therapist_a.pk, "starts_at": "2030-01-01T09:00:00Z",
               "centre": world.centre_b.pk}
    response = as_user(world.staff_a).post("/api/appointments/", payload, format="json")
    assert response.status_code == 201
    assert Appointment.objects.get(pk=response.json()["id"]).centre == world.centre_a


def test_create_cannot_reference_records_of_another_centre(world, as_user):
    """IDOR through a foreign key in the request body."""
    client = as_user(world.staff_a)
    other_patient = {"patient": world.pb.pk, "therapist": world.therapist_a.pk, "starts_at": "2030-01-01T09:00:00Z"}
    other_therapist = {"patient": world.pa1.pk, "therapist": world.therapist_b.pk, "starts_at": "2030-01-01T09:00:00Z"}
    for payload in (other_patient, other_therapist):
        response = client.post("/api/appointments/", payload, format="json")
        assert response.status_code == 400
        assert "does not exist" in str(response.json())  # same message as a non-existent id


def test_staff_without_centre_cannot_create(world, as_user):
    response = as_user(world.staff_no_centre).post("/api/patients/", {"fiscal_code": "DEMO-CF-0009"}, format="json")
    assert response.status_code == 403


def test_patient_list_has_no_health_data(world, as_user):
    rows = as_user(world.doctor_a).get("/api/patients/").json()
    assert rows and all(set(row) == {"id", "centre"} for row in rows)


def test_detail_read_is_audited_for_the_data_subject(world, as_user):
    response = as_user(world.therapist_a).get(f"/api/patients/{world.pa1.pk}/")
    assert response.status_code == 200
    assert response.json()["clinical_notes"] == "note A1"
    access = AuditEvent.objects.get(event=AuditEvent.Event.DATA_ACCESS)
    assert (access.actor_id, access.target_id) == (str(world.therapist_a.pk), str(world.pa1.pk))


def test_front_office_does_not_see_clinical_notes(world, as_user):
    data = as_user(world.staff_a).get(f"/api/patients/{world.pa1.pk}/").json()
    assert "clinical_notes" not in data
    assert data["fiscal_code"] == "DEMO-CF-0001"


def test_admin_cannot_read_patients(world, as_user):
    """No rule for the role at all: 403 before any lookup, the same for existing and missing ids."""
    client = as_user(world.admin)
    assert client.get(f"/api/patients/{world.pa1.pk}/").status_code == 403
    assert client.get("/api/patients/999999/").status_code == 403
    assert client.get("/api/patients/").status_code == 403


def test_doctor_can_write_notes_staff_cannot(world, as_user):
    as_user(world.doctor_a).patch(f"/api/patients/{world.pa1.pk}/", {"clinical_notes": "aggiornate"}, format="json")
    as_user(world.staff_a).patch(f"/api/patients/{world.pa2.pk}/", {"clinical_notes": "manomesse"}, format="json")
    assert Patient.objects.get(pk=world.pa1.pk).clinical_notes == "aggiornate"
    assert Patient.objects.get(pk=world.pa2.pk).clinical_notes == "note A2"  # field not writable for staff
