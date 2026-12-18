#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Password encryption for exported settings files.

An encrypted settings file is a small JSON/YAML document (the "envelope") holding the normal settings
file, encrypted: the key comes from the password with scrypt (Python's hashlib) and the content is
encrypted with AES-256-GCM, which needs the `cryptography` package. That package is optional: without
it, exports are written unencrypted (with a warning) and encrypted files can't be imported.
"""

import base64
import hashlib
import json
import os

from typing import Any, Dict, Optional

ENVELOPE_KEY = "malcolm_encrypted_settings"
ENVELOPE_VERSION = 1
_CIPHER = "AES-256-GCM"
_KDF = "scrypt"
# scrypt cost: N=2^15, r=8, p=1 needs 32 MiB, well within what any Malcolm host has
_SCRYPT_N = 2**15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_BYTES = 16
_NONCE_BYTES = 12

CRYPTOGRAPHY_MISSING = (
    "Encrypting or decrypting a settings file needs the Python 'cryptography' package "
    "(e.g., pip install cryptography)"
)


class SettingsDecryptionError(ValueError):
    """The password is wrong, or the encrypted settings file was changed or damaged."""


def cryptography_available() -> bool:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401

        return True
    except Exception:
        return False


def _aesgcm(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(key)


def _derive_key(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=128 * r * n * 2,
        dklen=32,
    )


def _associated_data(envelope: Dict[str, Any]) -> bytes:
    # everything in the envelope but the ciphertext is authenticated along with it
    header = {k: v for k, v in envelope.items() if k != "ciphertext"}
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def is_encrypted_settings(data: Any) -> bool:
    return isinstance(data, dict) and (ENVELOPE_KEY in data)


def encrypt_settings(settings: Dict[str, Any], password: str) -> Dict[str, Any]:
    """Encrypt a settings dictionary with password, returning the envelope to write out."""
    if not password:
        raise ValueError("a password is required to encrypt a settings file")
    if not cryptography_available():
        raise RuntimeError(CRYPTOGRAPHY_MISSING)
    salt = os.urandom(_SALT_BYTES)
    nonce = os.urandom(_NONCE_BYTES)
    envelope: Dict[str, Any] = {
        ENVELOPE_KEY: ENVELOPE_VERSION,
        "cipher": _CIPHER,
        "kdf": {
            "name": _KDF,
            "n": _SCRYPT_N,
            "r": _SCRYPT_R,
            "p": _SCRYPT_P,
            "salt": base64.b64encode(salt).decode("ascii"),
        },
        "nonce": base64.b64encode(nonce).decode("ascii"),
    }
    key = _derive_key(password, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    plaintext = json.dumps(settings, sort_keys=True).encode("utf-8")
    ciphertext = _aesgcm(key).encrypt(nonce, plaintext, _associated_data(envelope))
    envelope["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
    return envelope


def decrypt_settings(envelope: Dict[str, Any], password: Optional[str]) -> Dict[str, Any]:
    """Decrypt an envelope written by encrypt_settings.

    Raises:
        SettingsDecryptionError: wrong password, or a changed/damaged file
        RuntimeError: the cryptography package isn't available
        ValueError: not a supported envelope, or no password given
    """
    if not is_encrypted_settings(envelope):
        raise ValueError("not an encrypted Malcolm settings file")
    if envelope.get(ENVELOPE_KEY) != ENVELOPE_VERSION:
        raise ValueError(f"unsupported encrypted settings file version: {envelope.get(ENVELOPE_KEY)}")
    if envelope.get("cipher") != _CIPHER or (envelope.get("kdf") or {}).get("name") != _KDF:
        raise ValueError("unsupported encryption in settings file")
    if not password:
        raise ValueError("this settings file is encrypted, and no password was given")
    if not cryptography_available():
        raise RuntimeError(CRYPTOGRAPHY_MISSING)
    try:
        kdf = envelope["kdf"]
        key = _derive_key(password, base64.b64decode(kdf["salt"]), int(kdf["n"]), int(kdf["r"]), int(kdf["p"]))
        nonce = base64.b64decode(envelope["nonce"])
        ciphertext = base64.b64decode(envelope["ciphertext"])
    except Exception as e:
        raise ValueError(f"damaged encrypted settings file: {e}") from e
    try:
        from cryptography.exceptions import InvalidTag

        plaintext = _aesgcm(key).decrypt(nonce, ciphertext, _associated_data(envelope))
    except InvalidTag as e:
        raise SettingsDecryptionError(
            "could not decrypt the settings file: wrong password, or the file was changed"
        ) from e
    data = json.loads(plaintext.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("decrypted settings file isn't a dictionary")
    return data


def read_password_file(path: str) -> str:
    """The password in a file: its first line, without the line ending."""
    with open(path, "r", encoding="utf-8") as f:
        return f.readline().rstrip("\r\n")
