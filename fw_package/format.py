"""On-the-wire package format.

    +--------------------+  0
    |  header, 64 bytes  |
    +--------------------+  64
    |  payload           |     ciphertext (or plaintext if --plain)
    +--------------------+  64 + payload_len
    |  tag, 32 bytes     |     HMAC-SHA256 over header || payload
    +--------------------+

Everything is little-endian, because every MCU that will parse this is.
The header is fixed-size and self-describing so a bootloader can read it with a
single struct copy and no allocation.
"""

from __future__ import annotations

import binascii
import struct
from dataclasses import dataclass

MAGIC = b"KFWP"
FORMAT_VERSION = 1

HEADER_SIZE = 64
TAG_SIZE = 32
IV_SIZE = 16
KEY_SIZE = 32                 # master key; enc and mac keys are derived from it

FLAG_ENCRYPTED = 1 << 0

#: magic, format_ver, flags, maj, min, patch, reserved0,
#: payload_len, plain_len, plain_crc32, key_id, iv[16], reserved1[16]
_HEADER_STRUCT = struct.Struct("<4sHHHHHHIIII16s16s")

assert _HEADER_STRUCT.size == HEADER_SIZE, _HEADER_STRUCT.size


class FormatError(ValueError):
    """The file is not a valid package."""


@dataclass
class Header:
    version: tuple = (0, 0, 0)
    flags: int = FLAG_ENCRYPTED
    payload_len: int = 0
    plain_len: int = 0
    plain_crc32: int = 0
    key_id: int = 0
    iv: bytes = b"\x00" * IV_SIZE
    format_version: int = FORMAT_VERSION

    @property
    def encrypted(self) -> bool:
        return bool(self.flags & FLAG_ENCRYPTED)

    @property
    def version_str(self) -> str:
        return "{}.{}.{}".format(*self.version)

    def pack(self) -> bytes:
        if len(self.iv) != IV_SIZE:
            raise FormatError(f"iv must be {IV_SIZE} bytes, got {len(self.iv)}")
        major, minor, patch = self.version
        for name, value in (("major", major), ("minor", minor), ("patch", patch)):
            if not 0 <= value <= 0xFFFF:
                raise FormatError(f"version {name} out of range: {value}")
        return _HEADER_STRUCT.pack(
            MAGIC, self.format_version, self.flags,
            major, minor, patch, 0,
            self.payload_len, self.plain_len, self.plain_crc32, self.key_id,
            self.iv, b"\x00" * 16,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> "Header":
        if len(raw) < HEADER_SIZE:
            raise FormatError(
                f"truncated header: need {HEADER_SIZE} bytes, got {len(raw)}")

        (magic, format_version, flags, major, minor, patch, _reserved0,
         payload_len, plain_len, plain_crc32, key_id, iv, _reserved1) = \
            _HEADER_STRUCT.unpack(raw[:HEADER_SIZE])

        if magic != MAGIC:
            raise FormatError(
                f"bad magic {magic!r}, expected {MAGIC!r} - this is not a "
                f"fw-package file")
        if format_version != FORMAT_VERSION:
            raise FormatError(
                f"unsupported format version {format_version}; this build "
                f"understands version {FORMAT_VERSION}")

        return cls(
            version=(major, minor, patch),
            flags=flags,
            payload_len=payload_len,
            plain_len=plain_len,
            plain_crc32=plain_crc32,
            key_id=key_id,
            iv=iv,
            format_version=format_version,
        )


def crc32(data: bytes) -> int:
    """CRC32 of the plaintext image, matching the STM32 CRC peripheral's
    reflected polynomial as implemented by zlib/binascii."""
    return binascii.crc32(data) & 0xFFFFFFFF


def split(blob: bytes) -> tuple:
    """Split a package into (header, header_bytes, payload, tag)."""
    header = Header.unpack(blob)
    expected = HEADER_SIZE + header.payload_len + TAG_SIZE
    if len(blob) != expected:
        raise FormatError(
            f"length mismatch: header declares a {header.payload_len}-byte payload "
            f"so the file should be {expected} bytes, but it is {len(blob)}")

    header_bytes = blob[:HEADER_SIZE]
    payload = blob[HEADER_SIZE:HEADER_SIZE + header.payload_len]
    tag = blob[HEADER_SIZE + header.payload_len:]
    return header, header_bytes, payload, tag
