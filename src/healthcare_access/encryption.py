"""Field-level encryption: AES-256-GCM, key identifiers, context binding and key rotation.

Stored format::

    enc:v1:<kid>:<base64url(nonce || ciphertext || tag)>

* ``kid`` is derived from the key, so each value says which key decrypts it: rotation knows which
  rows still need work and decryption never has to try keys one by one.
* the associated data is ``<app_label>.<model>.<field>``: a ciphertext copied into another column
  (e.g. a patient's encrypted notes pasted into a field shown to more people) fails to decrypt.
* every failure raises :class:`DecryptionError`. Nothing is silently turned into ``None`` or
  returned as ciphertext: a ``None`` that gets saved back would destroy the data.

Keys come from ``HEALTHCARE_ACCESS["FIELD_ENCRYPTION_KEYS"]``: the first encrypts, all decrypt.
Rotation = put a new key first, run ``manage.py rotate_field_keys``, then remove the old key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.core.exceptions import ImproperlyConfigured
from django.db import models, transaction
from django.db.models.functions import Cast

from . import conf

PREFIX = "enc:v1:"
NONCE_BYTES = 12


class DecryptionError(Exception):
    """The stored value cannot be decrypted (unknown key, tampering, wrong column, not encrypted)."""


def generate_key() -> str:
    return base64.urlsafe_b64encode(AESGCM.generate_key(bit_length=256)).decode()


def _b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def key_id(key: bytes) -> str:
    return hashlib.sha256(b"healthcare_access.kid" + key).hexdigest()[:8]


class KeyRing:
    def __init__(self, encoded_keys):
        if not encoded_keys:
            raise ImproperlyConfigured("HEALTHCARE_ACCESS['FIELD_ENCRYPTION_KEYS'] is empty")
        self._keys: dict[str, AESGCM] = {}
        self.primary = ""
        for encoded in encoded_keys:
            try:
                raw = _b64decode(encoded)
            except (binascii.Error, ValueError, TypeError) as exc:
                raise ImproperlyConfigured("field encryption key is not valid base64url") from exc
            if len(raw) != 32:
                raise ImproperlyConfigured("field encryption keys must be 32 bytes (AES-256)")
            kid = key_id(raw)
            if kid in self._keys:
                raise ImproperlyConfigured("duplicate field encryption key")
            self._keys[kid] = AESGCM(raw)
            self.primary = self.primary or kid

    def encrypt(self, plaintext: str, context: str) -> str:
        nonce = os.urandom(NONCE_BYTES)
        sealed = self._keys[self.primary].encrypt(nonce, plaintext.encode(), context.encode())
        return f"{PREFIX}{self.primary}:{base64.urlsafe_b64encode(nonce + sealed).decode().rstrip('=')}"

    def decrypt(self, token: str, context: str) -> str:
        kid, blob = parse(token)
        aead = self._keys.get(kid)
        if aead is None:
            raise DecryptionError(f"no key with id {kid} is configured")
        try:
            return aead.decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:], context.encode()).decode()
        except InvalidTag as exc:
            raise DecryptionError("authentication failed: tampered value, wrong key or wrong column") from exc


def parse(token: str) -> tuple[str, bytes]:
    if not token.startswith(PREFIX):
        raise DecryptionError("value is not encrypted")
    kid, sep, body = token[len(PREFIX):].partition(":")
    try:
        blob = _b64decode(body)
    except (binascii.Error, ValueError) as exc:
        raise DecryptionError("malformed encrypted value") from exc
    if not sep or len(blob) < NONCE_BYTES + 16:
        raise DecryptionError("malformed encrypted value")
    return kid, blob


@lru_cache(maxsize=4)
def _keyring(keys: tuple[str, ...]) -> KeyRing:
    return KeyRing(keys)


def keyring() -> KeyRing:
    return _keyring(tuple(conf.get("FIELD_ENCRYPTION_KEYS")))


class EncryptedTextField(models.TextField):
    """A TextField stored encrypted. In Python the value is always plaintext.

    Encryption is randomised, so the database cannot compare values: every lookup except
    ``isnull`` is refused instead of silently matching nothing.
    """

    description = "Text encrypted with AES-256-GCM"

    def context(self) -> str:
        return f"{self.model._meta.label_lower}.{self.name}"

    def get_prep_value(self, value):
        value = super().get_prep_value(value)
        if value is None:
            return None
        # Always encrypt: a plaintext that happens to look like a token is still plaintext.
        return keyring().encrypt(value, self.context())

    def from_db_value(self, value, expression, connection):
        if value is None:
            return None
        if not value.startswith(PREFIX) and conf.get("ALLOW_PLAINTEXT_READ"):
            return value
        return keyring().decrypt(value, self.context())

    def get_lookup(self, lookup_name):
        return super().get_lookup(lookup_name) if lookup_name == "isnull" else None


def encrypted_fields():
    from django.apps import apps

    for model in apps.get_models():
        for field in model._meta.concrete_fields:
            if isinstance(field, EncryptedTextField):
                yield model, field


def rotate_field(model, field_name: str, *, batch_size: int = 500, dry_run: bool = False) -> int:
    """Re-encrypt with the primary key every value of ``field_name`` stored under another key.

    Also encrypts leftover plaintext when ``ALLOW_PLAINTEXT_READ`` is on (migration of old data).
    Returns the number of rows that needed it.
    """
    ring = keyring()
    field = model._meta.get_field(field_name)
    context = field.context()
    manager = model._default_manager
    allow_plaintext = conf.get("ALLOW_PLAINTEXT_READ")

    def raw_values(queryset):
        # Cast to a plain TextField: read the stored ciphertext, bypassing from_db_value().
        return queryset.annotate(_raw=Cast(field_name, output_field=models.TextField())).values_list("pk", "_raw")

    def needs_work(raw: str) -> bool:
        if raw.startswith(PREFIX):
            return parse(raw)[0] != ring.primary
        if not allow_plaintext:
            raise DecryptionError(f"{context}: found a value that is not encrypted")
        return True

    # First pass collects only primary keys, so the table is not modified while it is being read.
    stale = [pk for pk, raw in raw_values(manager.exclude(**{f"{field_name}__isnull": True})) if needs_work(raw)]
    if dry_run:
        return len(stale)
    for start in range(0, len(stale), batch_size):
        with transaction.atomic():
            batch = raw_values(manager.select_for_update().filter(pk__in=stale[start:start + batch_size]))
            for pk, raw in batch:
                if not needs_work(raw):  # rotated concurrently
                    continue
                plaintext = ring.decrypt(raw, context) if raw.startswith(PREFIX) else raw
                manager.filter(pk=pk).update(**{field_name: plaintext})  # get_prep_value re-encrypts
    return len(stale)
