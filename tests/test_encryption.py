"""Field encryption: round-trip, what is really stored, fail-closed behaviour, key rotation."""

import base64
from io import StringIO

import pytest
from django.core.exceptions import FieldError, ImproperlyConfigured
from django.core.management import call_command
from django.db import connection
from django.db.models import TextField
from django.db.models.functions import Cast

from example.clinic.models import Patient
from healthcare_access.checks import check_encryption_keys
from healthcare_access.encryption import PREFIX, DecryptionError, KeyRing, generate_key, key_id, parse, rotate_field

KEY_1 = "ZXhhbXBsZS1vbmx5LWtleS1kby1ub3QtdXNlLTAwMDE="  # base64url("example-only-key-do-not-use-0001")
KEY_2 = "ZXhhbXBsZS1vbmx5LWtleS1kby1ub3QtdXNlLTAwMDI="  # base64url("example-only-key-do-not-use-0002")


def raw(patient, field="clinical_notes"):
    return Patient.objects.annotate(r=Cast(field, TextField())).values_list("r", flat=True).get(pk=patient.pk)


def set_raw(patient, field, value):
    with connection.cursor() as cursor:  # bypass the field, as an attacker with database access would
        cursor.execute(f"UPDATE clinic_patient SET {field} = %s WHERE id = %s", [value, patient.pk])  # noqa: S608


def use_keys(settings, *keys, **extra):
    settings.HEALTHCARE_ACCESS = {**settings.HEALTHCARE_ACCESS, "FIELD_ENCRYPTION_KEYS": list(keys), **extra}


def test_round_trip_and_ciphertext_at_rest(world):
    stored = raw(world.pa1)
    assert stored.startswith(PREFIX) and "note A1" not in stored
    assert Patient.objects.get(pk=world.pa1.pk).clinical_notes == "note A1"


def test_same_plaintext_gives_different_ciphertexts(world):
    assert raw(world.pa1, "fiscal_code") != raw(world.pa2, "fiscal_code")
    world.pa2.clinical_notes = "note A1"
    world.pa2.save()
    assert raw(world.pa1) != raw(world.pa2)


def test_unicode_and_empty_values(world):
    world.pa1.clinical_notes = ""
    world.pa1.save()
    assert raw(world.pa1).startswith(PREFIX)  # even emptiness is not disclosed
    world.pa2.clinical_notes = "àèìòù – 你好 – \N{SYRINGE}"
    world.pa2.save()
    assert Patient.objects.get(pk=world.pa1.pk).clinical_notes == ""
    assert Patient.objects.get(pk=world.pa2.pk).clinical_notes == "àèìòù – 你好 – \N{SYRINGE}"


def test_value_that_looks_encrypted_is_still_encrypted(world):
    """The original skipped encryption for anything starting with 'gAAAAA': user input could too."""
    tricky = f"{PREFIX}{key_id(b'x' * 32)}:AAAA"
    world.pa1.clinical_notes = tricky
    world.pa1.save()
    assert raw(world.pa1) != tricky
    assert Patient.objects.get(pk=world.pa1.pk).clinical_notes == tricky


def test_tampering_is_detected(world):
    stored = raw(world.pa1)
    kid, blob = parse(stored)
    flipped = bytearray(blob)
    flipped[-1] ^= 1
    set_raw(world.pa1, "clinical_notes", f"{PREFIX}{kid}:{base64.urlsafe_b64encode(bytes(flipped)).decode()}")
    with pytest.raises(DecryptionError):
        Patient.objects.get(pk=world.pa1.pk)


def test_ciphertext_moved_to_another_column_does_not_decrypt(world):
    set_raw(world.pa1, "fiscal_code", raw(world.pa1, "clinical_notes"))
    with pytest.raises(DecryptionError, match="wrong column"):
        Patient.objects.get(pk=world.pa1.pk)


def test_ciphertext_moved_to_another_row_decrypts_as_that_row(world):
    """Documented limit: binding is per column, not per row (the pk does not exist before the insert)."""
    set_raw(world.pa2, "clinical_notes", raw(world.pa1))
    assert Patient.objects.get(pk=world.pa2.pk).clinical_notes == "note A1"


def test_unknown_key_fails_closed(world, settings):
    """The original returned None on failure: the next save() would have overwritten the data with NULL."""
    use_keys(settings, KEY_2)
    with pytest.raises(DecryptionError, match="no key"):
        Patient.objects.get(pk=world.pa1.pk)


def test_plaintext_in_the_column_is_refused_unless_migrating(world, settings):
    set_raw(world.pa1, "clinical_notes", "legacy plaintext")
    with pytest.raises(DecryptionError, match="not encrypted"):
        Patient.objects.get(pk=world.pa1.pk)
    use_keys(settings, KEY_1, ALLOW_PLAINTEXT_READ=True)
    assert Patient.objects.get(pk=world.pa1.pk).clinical_notes == "legacy plaintext"
    assert rotate_field(Patient, "clinical_notes") == 1
    use_keys(settings, KEY_1)
    assert Patient.objects.get(pk=world.pa1.pk).clinical_notes == "legacy plaintext"
    assert raw(world.pa1).startswith(PREFIX)


def test_lookups_on_encrypted_fields_are_refused(world):
    with pytest.raises(FieldError):
        list(Patient.objects.filter(fiscal_code="DEMO-CF-0001"))
    assert Patient.objects.filter(clinical_notes__isnull=False).count() == 3


def test_key_rotation(world, settings):
    old_kid = parse(raw(world.pa1))[0]
    use_keys(settings, KEY_2, KEY_1)  # new primary first, old key still readable
    assert Patient.objects.get(pk=world.pa1.pk).clinical_notes == "note A1"

    out = StringIO()
    call_command("rotate_field_keys", "--dry-run", stdout=out)
    assert "clinic.patient.clinical_notes: 3 to rotate" in out.getvalue()
    assert parse(raw(world.pa1))[0] == old_kid  # dry run changed nothing

    call_command("rotate_field_keys", stdout=StringIO())
    new_kid = parse(raw(world.pa1))[0]
    assert new_kid != old_kid

    use_keys(settings, KEY_2)  # the old key can now be removed
    assert [p.clinical_notes for p in Patient.objects.order_by("pk")] == ["note A1", "note A2", "note B"]
    assert rotate_field(Patient, "clinical_notes") == 0  # idempotent


def test_rotate_command_rejects_unknown_fields(world):
    from django.core.management.base import CommandError

    with pytest.raises(CommandError):
        call_command("rotate_field_keys", "clinic.patient.nonexistent", stdout=StringIO())


@pytest.mark.parametrize("keys", [["not base64 !!"], ["c2hvcnQ="], [KEY_1, KEY_1]])
def test_bad_key_configuration(keys):
    with pytest.raises(ImproperlyConfigured):
        KeyRing(keys)


def test_system_check_reports_missing_and_bad_keys(settings):
    use_keys(settings)
    assert [e.id for e in check_encryption_keys()] == ["healthcare_access.E001"]
    use_keys(settings, "c2hvcnQ=")
    assert [e.id for e in check_encryption_keys()] == ["healthcare_access.E002"]
    use_keys(settings, KEY_1, ALLOW_PLAINTEXT_READ=True)
    assert [e.id for e in check_encryption_keys()] == ["healthcare_access.W001"]


def test_generated_keys_are_valid_and_distinct():
    a, b = generate_key(), generate_key()
    assert a != b
    KeyRing([a, b])
