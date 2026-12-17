from django.urls import path

from . import views

app_name = "healthcare_access"

urlpatterns = [
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("session/", views.session_status, name="session-status"),
    path("session/keepalive/", views.session_keepalive, name="session-keepalive"),
]
