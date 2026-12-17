"""Test-only password hasher: fast, and counts how many times a hash is computed."""

from django.contrib.auth.hashers import MD5PasswordHasher


class CountingHasher(MD5PasswordHasher):
    algorithm = "counting_md5"
    calls = 0

    def encode(self, password, salt):  # verify() goes through encode() too
        type(self).calls += 1
        return super().encode(password, salt)
