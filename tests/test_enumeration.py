"""An attacker must not learn whether an account exists, is active, or is locked."""

import pytest

from example.clinic.models import User
from example.hashers import CountingHasher

from .conftest import IP_1, IP_2, PW


def attempt(api, username, password, ip=IP_1):
    return api.post("/auth/login/", {"username": username, "password": password}, format="json", REMOTE_ADDR=ip)


@pytest.fixture
def special_accounts(world):
    User.objects.filter(pk=world.therapist_a2.pk).update(is_active=False)
    world.staff_b.set_unusable_password()  # e.g. an account waiting for activation
    world.staff_b.save()
    return world


CASES = {
    "unknown user": ("utente.inesistente", "wrong"),
    "wrong password": ("medico.nord", "wrong"),
    "inactive user, right password": ("terapista.nord2", PW),
    "no usable password": ("segreteria.sud", "wrong"),
}


def test_every_failure_looks_the_same(special_accounts, api):
    responses = {name: attempt(api, *creds) for name, creds in CASES.items()}
    bodies = {(r.status_code, r.content) for r in responses.values()}
    assert len(bodies) == 1, responses


@pytest.mark.parametrize("case", CASES)
def test_every_failure_costs_exactly_one_hash(special_accounts, api, case):
    """Timing: Django skips hashing for unusable passwords, which would make those accounts stand out."""
    CountingHasher.calls = 0
    attempt(api, *CASES[case])
    assert CountingHasher.calls == 1


def test_locked_attempt_also_costs_one_hash(world, api):
    for _ in range(3):
        attempt(api, "medico.nord", "wrong")
    CountingHasher.calls = 0
    assert attempt(api, "medico.nord", PW).status_code == 401
    assert CountingHasher.calls == 1


def test_locked_response_is_the_same_as_wrong_password(world, api):
    wrong = attempt(api, "medico.nord", "wrong", IP_2)
    for _ in range(3):
        attempt(api, "medico.nord", "wrong")
    locked = attempt(api, "medico.nord", PW)
    assert (locked.status_code, locked.content) == (wrong.status_code, wrong.content)


def test_unknown_users_are_locked_like_real_ones(world, api):
    """Otherwise "after 3 failures I get locked" would itself reveal that the account exists."""
    for name in ("medico.nord", "utente.inesistente"):
        for _ in range(3):
            attempt(api, name, "wrong")
    from healthcare_access import lockout

    assert lockout.check("medico.nord", IP_1).reason == lockout.check("utente.inesistente", IP_1).reason == "locked"


def test_ambiguous_case_insensitive_match_logs_nobody_in(world, api):
    """Two accounts differing only in case: the original backend silently picked the oldest one."""
    User.objects.create_user(username="Doppio", password=PW, role=User.Role.STAFF, centre=world.centre_a)
    User.objects.create_user(username="DOPPIO", password=PW, role=User.Role.STAFF, centre=world.centre_a)
    assert attempt(api, "doppio", PW).status_code == 401
    assert attempt(api, "DOPPIO", PW, IP_2).status_code == 200  # an exact match is unambiguous


def test_malformed_payloads_get_the_same_answer(world, api):
    reference = attempt(api, "medico.nord", "wrong", IP_2).content
    for payload in ({}, {"username": "medico.nord"}, {"username": ["x"], "password": {"a": 1}}):
        response = api.post("/auth/login/", payload, format="json", REMOTE_ADDR=IP_1)
        assert (response.status_code, response.content) == (401, reference)
