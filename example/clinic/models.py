"""A deliberately small multi-centre clinic: enough to exercise every rule of the policies."""

from django.contrib.auth.models import AbstractUser
from django.db import models

from healthcare_access.encryption import EncryptedTextField


class Centre(models.Model):
    name = models.CharField(max_length=100)

    def __str__(self):
        return self.name


class User(AbstractUser):
    class Role(models.TextChoices):
        PATIENT = "PATIENT"
        THERAPIST = "THERAPIST"
        DOCTOR = "DOCTOR"
        STAFF = "STAFF"
        ADMIN = "ADMIN"

    role = models.CharField(max_length=20, choices=Role.choices, blank=True)
    centre = models.ForeignKey(Centre, null=True, blank=True, on_delete=models.PROTECT)


class Patient(models.Model):
    user = models.OneToOneField(User, null=True, blank=True, on_delete=models.SET_NULL, related_name="patient_profile")
    centre = models.ForeignKey(Centre, on_delete=models.PROTECT, related_name="patients")
    fiscal_code = EncryptedTextField()
    clinical_notes = EncryptedTextField(blank=True, default="")

    def __str__(self):
        return f"Patient #{self.pk}"


class Appointment(models.Model):
    class Status(models.TextChoices):
        BOOKED = "BOOKED"
        CANCELLED = "CANCELLED"

    patient = models.ForeignKey(Patient, on_delete=models.PROTECT, related_name="appointments")
    therapist = models.ForeignKey(User, on_delete=models.PROTECT, related_name="assigned_appointments")
    centre = models.ForeignKey(Centre, on_delete=models.PROTECT, related_name="appointments")
    starts_at = models.DateTimeField()
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.BOOKED)

    def __str__(self):
        return f"Appointment #{self.pk}"
