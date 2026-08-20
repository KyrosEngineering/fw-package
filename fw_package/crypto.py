"""Key handling and the primitives.

Two rules the rest of the package depends on:

1. **Separate keys for separate jobs.** The encryption key and the MAC key are
   derived from the master key with HKDF-SHA256 using distinct info strings.
   Using one key for both is the classic way to turn two sound primitives into
   one unsound construction.
2. **Encrypt-then-MAC.** The tag covers the header *and* the ciphertext, and it
   is verified before a single byte is decrypted. A bootloader that decrypts
   first is a bootloader that will happily process attacker-chosen plaintext.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .format import IV_SIZE, KEY_SIZE

ENC_INFO = b"fw-package/v1/encryption"
MAC_INFO = b"fw-package/v1/authentication"
IV_INFO = b"fw-package/v1/deterministic-iv"

AES_BLOCK_BITS = 128


class KeyError_(ValueError):
    """The key material is unusable."""


class AuthenticationError(ValueError):
    """The tag did not verify. The package is forged, corrupt, or not yours."""


def load_key(path) -> bytes:
    """Read a master key from a file.

    Accepts 64 hex characters (with optional whitespace and a `0x` prefix) or a
    raw 32-byte binary file. Hex is the default because it survives email,
    copy-paste and Windows text editors intact.
    """
    from pathlib import Path
    raw = Path(path).read_bytes()

    text = raw.decode("ascii", errors="ignore").strip()
    stripped = text.removeprefix("0x").removeprefix("0X")
    compact = "".join(stripped.split())
    if len(compact) == KEY_SIZE * 2:
        try:
            return bytes.fromhex(compact)
        except ValueError:
            pass

    if len(raw) == KEY_SIZE:
        return raw

    raise KeyError_(
        f"{path}: expected {KEY_SIZE * 2} hex characters or {KEY_SIZE} raw bytes, "
        f"got {len(raw)} bytes. Generate one with: fw-package keygen --out key.hex")


def generate_key() -> bytes:
    """A fresh master key from the OS CSPRNG."""
    return os.urandom(KEY_SIZE)


def _derive(master: bytes, info: bytes, length: int) -> bytes:
    if len(master) != KEY_SIZE:
        raise KeyError_(f"master key must be {KEY_SIZE} bytes, got {len(master)}")
    return HKDF(algorithm=hashes.SHA256(), length=length,
                salt=None, info=info).derive(master)


def encryption_key(master: bytes) -> bytes:
    return _derive(master, ENC_INFO, KEY_SIZE)


def mac_key(master: bytes) -> bytes:
    return _derive(master, MAC_INFO, KEY_SIZE)


def deterministic_iv(master: bytes, plaintext: bytes) -> bytes:
    """A reproducible IV, for byte-identical rebuilds and published test vectors.

    Derived from a key that is separate from the encryption key, over the
    plaintext. Identical input plus identical key gives an identical package -
    which is what makes a build reproducible - at the cost of leaking whether
    two packages carry the same image. For firmware, whose version number is in
    the clear header anyway, that is not a meaningful loss. Use random IVs
    (the default) if you disagree.
    """
    key = _derive(master, IV_INFO, KEY_SIZE)
    digest = hmac.HMAC(key, hashes.SHA256())
    digest.update(plaintext)
    return digest.finalize()[:IV_SIZE]


def random_iv() -> bytes:
    return os.urandom(IV_SIZE)


def encrypt(master: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """AES-256-CBC with PKCS#7 padding."""
    padder = padding.PKCS7(AES_BLOCK_BITS).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(encryption_key(master)), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def decrypt(master: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Inverse of :func:`encrypt`. Only call this after the tag has verified."""
    if len(ciphertext) % 16 != 0 or not ciphertext:
        raise AuthenticationError(
            "ciphertext length is not a whole number of AES blocks")
    cipher = Cipher(algorithms.AES(encryption_key(master)), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(AES_BLOCK_BITS).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError as exc:
        raise AuthenticationError(f"invalid padding after decryption: {exc}") from exc


def compute_tag(master: bytes, header: bytes, payload: bytes) -> bytes:
    """HMAC-SHA256 over header || payload."""
    digest = hmac.HMAC(mac_key(master), hashes.SHA256())
    digest.update(header)
    digest.update(payload)
    return digest.finalize()


def verify_tag(master: bytes, header: bytes, payload: bytes, tag: bytes) -> None:
    """Constant-time tag check. Raises :class:`AuthenticationError` on mismatch."""
    digest = hmac.HMAC(mac_key(master), hashes.SHA256())
    digest.update(header)
    digest.update(payload)
    try:
        digest.verify(tag)
    except InvalidSignature as exc:
        raise AuthenticationError(
            "authentication tag does not match. The package was modified, was "
            "built with a different key, or is not a fw-package file.") from exc
