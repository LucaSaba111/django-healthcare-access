"""Settings for the example project used by the test suite. Not for production use."""

SECRET_KEY = "example-only-not-a-real-secret"  # noqa: S105 - test settings
DEBUG = False
ALLOWED_HOSTS = ["testserver"]
USE_TZ = True

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "rest_framework",
    "healthcare_access",
    "example.clinic",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "healthcare_access.sessions.SessionTimeoutMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]

ROOT_URLCONF = "example.urls"
AUTH_USER_MODEL = "clinic.User"
AUTHENTICATION_BACKENDS = ["healthcare_access.backends.LockoutModelBackend"]
LOGIN_URL = "/login/"

DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}

# A fast hasher that counts its calls, so tests can prove every failure path costs one hash.
PASSWORD_HASHERS = ["example.hashers.CountingHasher"]

TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
    ]},
}]

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.SessionAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "UNAUTHENTICATED_USER": "django.contrib.auth.models.AnonymousUser",
}

HEALTHCARE_ACCESS = {
    # base64url of "example-only-key-do-not-use-0001"; real keys come from a vault or the environment.
    "FIELD_ENCRYPTION_KEYS": ["ZXhhbXBsZS1vbmx5LWtleS1kby1ub3QtdXNlLTAwMDE="],
    "SESSION_PASSIVE_PATHS": ["/auth/session/"],
    "LOCKOUT_ATTEMPTS": 3,
    "ACCOUNT_ATTEMPTS": 6,
    "IP_ATTEMPTS": 10,
}
