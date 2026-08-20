"""Pack, unpack and verify - the operations a build system and a bootloader need."""

from __future__ import annotations

from dataclasses import dataclass

from . import crypto
from .format import (
    FLAG_ENCRYPTED,
    HEADER_SIZE,
    IV_SIZE,
    TAG_SIZE,
    FormatError,
    Header,
    crc32,
    split,
)


class IntegrityError(ValueError):
    """The package authenticated but its contents don't match its own header."""


@dataclass
class Info:
    """Everything readable from a package without holding the key."""
    version: str
    encrypted: bool
    payload_len: int
    plain_len: int
    plain_crc32: str
    key_id: int
    iv: str
    total_size: int


def pack(plaintext: bytes, master: bytes, *, version=(0, 0, 0), key_id: int = 0,
         encrypted: bool = True, deterministic: bool = False,
         iv: bytes = None) -> bytes:
    """Build a package.

    Args:
        plaintext: the raw firmware image.
        master: 32-byte master key.
        version: (major, minor, patch), each 0-65535.
        key_id: which key this was built with, for fleets that rotate keys.
        encrypted: set False to package in the clear - still authenticated.
        deterministic: derive the IV from the plaintext so rebuilds are
            byte-identical. Ignored when `encrypted` is False.
        iv: use this IV instead of generating one. For test vectors.
    """
    if not plaintext:
        raise ValueError("refusing to package an empty image")

    if encrypted:
        if iv is None:
            iv = (crypto.deterministic_iv(master, plaintext) if deterministic
                  else crypto.random_iv())
        if len(iv) != IV_SIZE:
            raise ValueError(f"iv must be {IV_SIZE} bytes, got {len(iv)}")
        payload = crypto.encrypt(master, iv, plaintext)
    else:
        iv = b"\x00" * IV_SIZE
        payload = plaintext

    header = Header(
        version=tuple(version),
        flags=FLAG_ENCRYPTED if encrypted else 0,
        payload_len=len(payload),
        plain_len=len(plaintext),
        plain_crc32=crc32(plaintext),
        key_id=key_id,
        iv=iv,
    )

    header_bytes = header.pack()
    tag = crypto.compute_tag(master, header_bytes, payload)
    return header_bytes + payload + tag


def unpack(blob: bytes, master: bytes) -> bytes:
    """Authenticate, then decrypt, then check the plaintext against the header.

    Order matters. The tag is verified before anything is decrypted, and the
    CRC and length are checked after, so a package can only be accepted if it
    is both authentic and self-consistent.
    """
    header, header_bytes, payload, tag = split(blob)

    crypto.verify_tag(master, header_bytes, payload, tag)

    plaintext = (crypto.decrypt(master, header.iv, payload) if header.encrypted
                 else payload)

    if len(plaintext) != header.plain_len:
        raise IntegrityError(
            f"decrypted length {len(plaintext)} does not match the declared "
            f"{header.plain_len}")

    actual = crc32(plaintext)
    if actual != header.plain_crc32:
        raise IntegrityError(
            f"plaintext CRC32 0x{actual:08X} does not match the declared "
            f"0x{header.plain_crc32:08X}")

    return plaintext


def verify(blob: bytes, master: bytes) -> Info:
    """Full check without writing anything. Raises on any failure."""
    unpack(blob, master)
    return info(blob)


def info(blob: bytes) -> Info:
    """Read the header. No key required - this is what a field tech can run."""
    header = Header.unpack(blob)
    return Info(
        version=header.version_str,
        encrypted=header.encrypted,
        payload_len=header.payload_len,
        plain_len=header.plain_len,
        plain_crc32=f"0x{header.plain_crc32:08X}",
        key_id=header.key_id,
        iv=header.iv.hex(),
        total_size=HEADER_SIZE + header.payload_len + TAG_SIZE,
    )


def parse_version(text: str) -> tuple:
    """`1.2.3` -> (1, 2, 3)."""
    parts = text.strip().split(".")
    if len(parts) != 3:
        raise ValueError(f"version must look like MAJOR.MINOR.PATCH, got '{text}'")
    try:
        values = tuple(int(p) for p in parts)
    except ValueError as exc:
        raise ValueError(f"version components must be numbers: '{text}'") from exc
    for value in values:
        if not 0 <= value <= 0xFFFF:
            raise ValueError(f"version component out of range (0-65535): {value}")
    return values


__all__ = ["Info", "IntegrityError", "FormatError", "pack", "unpack", "verify",
           "info", "parse_version"]
