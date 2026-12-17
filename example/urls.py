from django.urls import include, path
from rest_framework.routers import DefaultRouter

from example.clinic import views

router = DefaultRouter()
router.register("patients", views.PatientViewSet, basename="patient")
router.register("appointments", views.AppointmentViewSet, basename="appointment")

urlpatterns = [
    path("auth/", include("healthcare_access.urls")),
    path("api/", include(router.urls)),
]
