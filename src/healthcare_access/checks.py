"""System checks: fail at startup, not at the first encrypted read."""

from django.core import checks
from django.core.exceptions import ImproperlyConfigured

from . import conf
from .encryption import KeyRing, encrypted_fields


@checks.register(checks.Tags.security)
def check_encryption_keys(app_configs=None, **kwargs):
    keys = conf.get("FIELD_ENCRYPTION_KEYS")
    if not keys:
        if any(True for _ in encrypted_fields()):
            return [checks.Error("EncryptedTextField in use but FIELD_ENCRYPTION_KEYS is empty",
                                 id="healthcare_access.E001")]
        return []
    try:
        KeyRing(keys)
    except ImproperlyConfigured as exc:
        return [checks.Error(str(exc), id="healthcare_access.E002")]
    if conf.get("ALLOW_PLAINTEXT_READ"):
        return [checks.Warning("ALLOW_PLAINTEXT_READ is on: turn it off once rotate_field_keys has run",
                               id="healthcare_access.W001")]
    return []


@checks.register(checks.Tags.security)
def check_middleware(app_configs=None, **kwargs):
    from django.conf import settings

    middleware = list(getattr(settings, "MIDDLEWARE", []))
    ours = "healthcare_access.sessions.SessionTimeoutMiddleware"
    auth = "django.contrib.auth.middleware.AuthenticationMiddleware"
    if ours in middleware and (auth not in middleware or middleware.index(ours) < middleware.index(auth)):
        return [checks.Error(f"{ours} must come after {auth}", id="healthcare_access.E003")]
    return []
