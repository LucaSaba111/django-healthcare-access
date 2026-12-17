from django.contrib import admin

from .models import AuditEvent, ConsentEvent


class ReadOnlyAdmin(admin.ModelAdmin):
    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(AuditEvent)
class AuditEventAdmin(ReadOnlyAdmin):
    list_display = ("created_at", "event", "outcome", "actor_role", "actor_id", "target_type", "target_id", "ip")
    list_filter = ("event", "outcome", "actor_role")
    search_fields = ("actor_id", "target_id", "subject_ref")
    date_hierarchy = "created_at"


@admin.register(ConsentEvent)
class ConsentEventAdmin(ReadOnlyAdmin):
    list_display = ("recorded_at", "subject", "purpose", "granted", "policy_version", "source")
    list_filter = ("purpose", "granted", "source", "policy_version")
