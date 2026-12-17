from rest_framework import serializers

from .models import Appointment, Patient, User
from .policies import PatientPolicy


class PatientSummarySerializer(serializers.ModelSerializer):
    """Lists never carry health data: clinical notes only appear in an audited detail read."""

    class Meta:
        model = Patient
        fields = ["id", "centre"]


class PatientRegistrySerializer(serializers.ModelSerializer):
    """Front-office view: identity data, no clinical notes."""

    class Meta:
        model = Patient
        fields = ["id", "centre", "fiscal_code"]
        read_only_fields = ["centre"]


class PatientClinicalSerializer(serializers.ModelSerializer):
    class Meta:
        model = Patient
        fields = ["id", "centre", "fiscal_code", "clinical_notes"]
        read_only_fields = ["centre", "fiscal_code"]


class VisiblePatientField(serializers.PrimaryKeyRelatedField):
    """A foreign key can only point to a record the caller may see (no IDOR through the payload)."""

    def get_queryset(self):
        return PatientPolicy().filter(Patient.objects.all(), self.context["request"].user)


class SameCentreTherapistField(serializers.PrimaryKeyRelatedField):
    def get_queryset(self):
        centre_id = self.context["request"].user.centre_id
        if centre_id is None:
            return User.objects.none()
        return User.objects.filter(role__in=[User.Role.THERAPIST, User.Role.DOCTOR], centre_id=centre_id,
                                   is_active=True)


class AppointmentSerializer(serializers.ModelSerializer):
    patient = VisiblePatientField()
    therapist = SameCentreTherapistField()

    class Meta:
        model = Appointment
        fields = ["id", "patient", "therapist", "centre", "starts_at", "status"]
        read_only_fields = ["centre", "status"]
