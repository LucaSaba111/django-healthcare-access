from rest_framework import mixins, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from healthcare_access.drf import PolicyViewSetMixin

from . import serializers
from .models import Appointment, Patient, User
from .policies import AppointmentPolicy, PatientPolicy

CLINICIANS = {User.Role.PATIENT, User.Role.THERAPIST, User.Role.DOCTOR}


class PatientViewSet(PolicyViewSetMixin, mixins.ListModelMixin, mixins.RetrieveModelMixin,
                     mixins.CreateModelMixin, mixins.UpdateModelMixin, viewsets.GenericViewSet):
    access_policy = PatientPolicy()
    queryset = Patient.objects.order_by("pk")
    http_method_names = ["get", "post", "patch", "head", "options"]

    def get_serializer_class(self):
        if self.action == "list":
            return serializers.PatientSummarySerializer
        if self.request.user.role in CLINICIANS:
            return serializers.PatientClinicalSerializer
        return serializers.PatientRegistrySerializer

    def perform_create(self, serializer):
        # The centre comes from the operator's account, never from the request body.
        serializer.save(centre_id=self.request.user.centre_id)


class AppointmentViewSet(PolicyViewSetMixin, viewsets.ModelViewSet):
    access_policy = AppointmentPolicy()
    queryset = Appointment.objects.order_by("pk")
    serializer_class = serializers.AppointmentSerializer
    http_method_names = ["get", "post", "patch", "delete", "head", "options"]
    policy_actions = {"cancel": "cancel"}

    def perform_create(self, serializer):
        serializer.save(centre_id=self.request.user.centre_id)

    @action(detail=True, methods=["post"])
    def cancel(self, request, pk=None):
        appointment = self.get_object()
        appointment.status = Appointment.Status.CANCELLED
        appointment.save(update_fields=["status"])
        return Response(self.get_serializer(appointment).data)

    @action(detail=False, methods=["get"])
    def export(self, request):
        """Intentionally missing from ``policy_actions``: shows that a forgotten mapping means "denied"."""
        return Response(self.get_serializer(self.get_queryset(), many=True).data)
