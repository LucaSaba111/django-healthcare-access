from django.apps import AppConfig


class HealthcareAccessConfig(AppConfig):
    name = "healthcare_access"
    verbose_name = "Healthcare access control"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self):
        from . import audit, checks, sessions  # noqa: F401 - registers signal receivers and system checks
