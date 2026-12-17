"""Brute-force protection (settings in the example project: 3 per pair, 6 per account, 10 per IP)."""

import pytest
from django.test import RequestFactory

from healthcare_access import lockout
from healthcare_access.net import client_ip

from .conftest import IP_1, IP_2, IP_3, PW

LOGIN = "/auth/login/"


def attempt(api, username, password, ip):
    return api.post(LOGIN, {"username": username, "password": password}, format="json", REMOTE_ADDR=ip)


def fail(api, username, ip, times):
    for _ in range(times):
        assert attempt(api, username, "wrong-password", ip).status_code == 401


def test_pair_is_locked_even_for_the_right_password(world, api):
    fail(api, "medico.nord", IP_1, 3)
    assert attempt(api, "medico.nord", PW, IP_1).status_code == 401


def test_lock_on_one_ip_does_not_lock_out_the_real_user(world, api):
    """The account-lockout DoS: an attacker must not be able to lock someone out from their own IP."""
    fail(api, "medico.nord", IP_1, 3)
    assert attempt(api, "medico.nord", PW, IP_2).status_code == 200


def test_username_case_does_not_give_extra_attempts(world, api):
    for variant in ("medico.nord", "MEDICO.NORD", "Medico.Nord"):
        fail(api, variant, IP_1, 1)
    assert attempt(api, "medico.nord", PW, IP_1).status_code == 401


def test_success_resets_the_pair_counter(world, api):
    fail(api, "medico.nord", IP_1, 2)
    assert attempt(api, "medico.nord", PW, IP_1).status_code == 200
    api.post("/auth/logout/")
    fail(api, "medico.nord", IP_1, 2)
    assert attempt(api, "medico.nord", PW, IP_1).status_code == 200


def test_lock_expires_after_cooloff(world, api, monkeypatch):
    fail(api, "medico.nord", IP_1, 3)
    now = lockout._now()
    monkeypatch.setattr(lockout, "_now", lambda: now + 15 * 60 + 1)
    assert attempt(api, "medico.nord", PW, IP_1).status_code == 200


def test_attempts_during_lock_do_not_extend_it(world, api, monkeypatch):
    fail(api, "medico.nord", IP_1, 3)
    start = lockout._now()
    monkeypatch.setattr(lockout, "_now", lambda: start + 10 * 60)
    fail(api, "medico.nord", IP_1, 5)  # refused, not counted
    monkeypatch.setattr(lockout, "_now", lambda: start + 15 * 60 + 1)
    assert attempt(api, "medico.nord", PW, IP_1).status_code == 200


def test_distributed_attack_on_one_account_spares_trusted_ips(world, api):
    """Many IPs, few attempts each: the pair lock never fires, the account counter does."""
    assert attempt(api, "medico.nord", PW, IP_3).status_code == 200  # IP_3 becomes trusted
    api.post("/auth/logout/")
    for i in range(6):
        fail(api, "medico.nord", f"192.0.2.{100 + i}", 1)
    assert attempt(api, "medico.nord", PW, "192.0.2.200").status_code == 401  # unknown IP: refused
    assert attempt(api, "medico.nord", PW, IP_3).status_code == 200  # the user's usual IP still works


def test_password_spraying_from_one_ip_is_locked(world, api):
    users = ["paziente.uno", "paziente.due", "terapista.nord", "terapista.nord2", "terapista.sud",
             "segreteria.nord", "segreteria.sud", "amministratore", "nessuno1", "nessuno2"]
    for name in users:
        fail(api, name, IP_1, 1)
    assert attempt(api, "medico.nord", PW, IP_1).status_code == 401
    assert attempt(api, "medico.nord", PW, IP_2).status_code == 200


def test_forged_x_forwarded_for_does_not_reset_the_counter(world, api):
    """The original code trusted the first X-Forwarded-For entry: a new fake IP per request bypassed the lock."""
    for i in range(3):
        api.post(LOGIN, {"username": "medico.nord", "password": "nope"}, format="json",
                 REMOTE_ADDR=IP_1, HTTP_X_FORWARDED_FOR=f"10.9.9.{i}")
    assert attempt(api, "medico.nord", PW, IP_1).status_code == 401


@pytest.mark.parametrize(("proxies", "xff", "expected"), [
    (0, "10.0.0.1", IP_1),                    # no proxy configured: header ignored
    (1, "10.0.0.1", "10.0.0.1"),              # one proxy: its own appended entry
    (1, "203.0.113.66, 10.0.0.1", "10.0.0.1"),     # client-supplied prefix ignored
    (2, "203.0.113.66, 10.0.0.1, 10.0.0.2", "10.0.0.1"),
    (2, "10.0.0.1", IP_1),                    # fewer hops than proxies: fall back to the socket
    (1, "not-an-ip", IP_1),
])
def test_client_ip_resolution(settings, proxies, xff, expected):
    settings.HEALTHCARE_ACCESS = {**settings.HEALTHCARE_ACCESS, "TRUSTED_PROXY_COUNT": proxies}
    request = RequestFactory().get("/", REMOTE_ADDR=IP_1, HTTP_X_FORWARDED_FOR=xff)
    assert client_ip(request) == expected


def test_cache_keys_contain_no_identifier(world, api):
    from django.core.cache import cache

    fail(api, "medico.nord", IP_1, 1)
    keys = " ".join(str(k) for k in cache._cache)  # LocMemCache internals, test only
    assert "medico" not in keys and IP_1 not in keys


def test_helpdesk_unlock(world, api):
    fail(api, "medico.nord", IP_1, 3)
    lockout.unlock("medico.nord", IP_1)
    assert attempt(api, "medico.nord", PW, IP_1).status_code == 200
