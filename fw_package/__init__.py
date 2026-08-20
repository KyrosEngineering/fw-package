"""Firmware image packaging: encrypt-then-MAC, versioned, verifiable before flash."""

from .crypto import (  # noqa: F401
    AuthenticationError,
    KeyError_,
    generate_key,
    load_key,
)
from .format import FormatError, Header, crc32  # noqa: F401
from .package import (  # noqa: F401
    Info,
    IntegrityError,
    info,
    pack,
    parse_version,
    unpack,
    verify,
)

__version__ = "1.0.0"
__all__ = [
    "AuthenticationError", "KeyError_", "generate_key", "load_key",
    "FormatError", "Header", "crc32",
    "Info", "IntegrityError", "info", "pack", "parse_version", "unpack", "verify",
    "__version__",
]
