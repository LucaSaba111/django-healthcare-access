"""Idle and absolute timeouts, enforced by the server."""

import pytest

from healthcare_access import sessions
from healthcare_access.models import AuditEvent

IDLE, ABSOLUTE = 15 * 60, 8 * 60 * 60


@pytest.fixture
def clock(monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(sessions, "_now", lambda: now[0])

    def advance(seconds):
        now[0] += seconds
    return advance


def test_idle_session_expires(world, as_user, clock):
    client = as_user(world.staff_a)
    assert client.get("/api/appointments/").status_code == 200
    clock(IDLE + 1)
    response = client.get("/api/appointments/", HTTP_ACCEPT="application/json")
    assert response.status_code == 401
    assert response.json() == {"detail": "session_expired"}
    # the session is gone on the server: going back does not resurrect it
    assert client.get("/api/appointments/").status_code in (401, 403)
    expired = AuditEvent.objects.get(event=AuditEvent.Event.SESSION_EXPIRED)
    assert expired.actor_id == str(world.staff_a.pk) and expired.detail["reason"] == "idle"


def test_activity_keeps_the_session_alive(world, as_user, clock):
    client = as_user(world.staff_a)
    for _ in range(5):
        clock(IDLE - 60)
        assert client.get("/api/appointments/").status_code == 200


def test_polling_status_is_not_activity(world, as_user, clock):
    client = as_user(world.staff_a)
    clock(IDLE - 60)
    status = client.get("/auth/session/").json()
    assert 0 < status["idle_remaining"] <= 60
    clock(120)
    assert client.get("/api/appointments/", HTTP_ACCEPT="application/json").status_code == 401


def test_keepalive_must_be_post(world, as_user, clock):
    client = as_user(world.staff_a)
    clock(IDLE - 60)
    assert client.get("/auth/session/keepalive/").status_code == 405
    assert client.post("/auth/session/keepalive/").json()["idle_remaining"] == IDLE
    clock(IDLE - 60)
    assert client.get("/api/appointments/").status_code == 200


def test_absolute_timeout_beats_activity(world, as_user, clock):
    """A stolen cookie kept warm by a script still dies at the absolute limit."""
    client = as_user(world.staff_a)
    elapsed = 0
    while elapsed + IDLE - 60 <= ABSOLUTE:
        clock(IDLE - 60)
        elapsed += IDLE - 60
        assert client.get("/api/appointments/").status_code == 200
    clock(IDLE - 60)
    assert client.get("/api/appointments/", HTTP_ACCEPT="application/json").status_code == 401
    assert AuditEvent.objects.get(event=AuditEvent.Event.SESSION_EXPIRED).detail["reason"] == "absolute"


def test_browser_request_is_redirected_with_a_local_next(world, as_user, clock):
    client = as_user(world.staff_a)
    clock(IDLE + 1)
    response = client.get("/api/appointments/?format=json", HTTP_ACCEPT="text/html")
    assert response.status_code == 302
    assert response["Location"] == "/login/?next=%2Fapi%2Fappointments%2F"


def test_logout_is_post_only_and_destroys_the_session(world, as_user):
    client = as_user(world.staff_a)
    assert client.get("/auth/logout/").status_code == 405
    assert client.get("/api/appointments/").status_code == 200
    assert client.post("/auth/logout/").status_code == 200
    assert client.get("/api/appointments/").status_code in (401, 403)


def test_login_rotates_the_session_key(world, api):
    api.get("/auth/session/")  # anonymous request
    api.cookies["sessionid"] = "attacker-chosen-session-id"
    response = api.post("/auth/login/", {"username": "medico.nord", "password": "correct-horse-battery-staple"},
                        format="json", REMOTE_ADDR="192.0.2.10")
    assert response.status_code == 200
    assert api.cookies["sessionid"].value != "attacker-chosen-session-id"
