"""Command-line entry point: `fw-package`.

    fw-package keygen --out key.hex
    fw-package pack app.bin --key key.hex --out app.pkg --version 1.2.3
    fw-package info app.pkg
    fw-package verify app.pkg --key key.hex
    fw-package unpack app.pkg --key key.hex --out recovered.bin
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .crypto import AuthenticationError, KeyError_, generate_key, load_key
from .format import FormatError
from .package import IntegrityError, info, pack, parse_version, unpack

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fw-package",
        description="Package a firmware image: encrypt-then-MAC, versioned, "
                    "verifiable before flash.")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="generate a 32-byte master key")
    keygen.add_argument("--out", type=Path, required=True)
    keygen.add_argument("--force", action="store_true",
                        help="overwrite an existing key file")

    p = sub.add_parser("pack", help="build a package from a raw image")
    p.add_argument("image", type=Path)
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--version", default="0.0.0", help="MAJOR.MINOR.PATCH")
    p.add_argument("--key-id", type=int, default=0)
    p.add_argument("--plain", action="store_true",
                   help="authenticate but do not encrypt")
    p.add_argument("--deterministic", action="store_true",
                   help="derive the IV from the image so rebuilds are identical")

    u = sub.add_parser("unpack", help="verify and recover the original image")
    u.add_argument("package", type=Path)
    u.add_argument("--key", type=Path, required=True)
    u.add_argument("--out", type=Path, required=True)

    v = sub.add_parser("verify", help="full check, writes nothing")
    v.add_argument("package", type=Path)
    v.add_argument("--key", type=Path, required=True)

    i = sub.add_parser("info", help="read the header (no key needed)")
    i.add_argument("package", type=Path)
    i.add_argument("--json", action="store_true")
    return parser


def _read(path: Path) -> bytes:
    return path.read_bytes()


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.command == "keygen":
            if args.out.exists() and not args.force:
                sys.stderr.write(
                    f"fw-package: {args.out} already exists. Overwriting a key "
                    f"orphans every package built with it. Pass --force if you "
                    f"are certain.\n")
                return EXIT_USAGE
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(generate_key().hex() + "\n", encoding="ascii")
            try:
                args.out.chmod(0o600)
            except OSError:
                pass          # best effort; Windows ACLs don't map cleanly
            sys.stdout.write(f"wrote {args.out}\n")
            sys.stdout.write(
                "Back this up now. Without it, no device that ships with the "
                "matching bootloader can ever be updated again.\n")
            return EXIT_OK

        if args.command == "pack":
            master = load_key(args.key)
            blob = pack(_read(args.image), master,
                        version=parse_version(args.version),
                        key_id=args.key_id,
                        encrypted=not args.plain,
                        deterministic=args.deterministic)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(blob)
            details = info(blob)
            sys.stdout.write(
                f"wrote {args.out} ({details.total_size} bytes)\n"
                f"  version   {details.version}\n"
                f"  image     {details.plain_len} bytes, CRC32 {details.plain_crc32}\n"
                f"  encrypted {'yes' if details.encrypted else 'no'}\n")
            return EXIT_OK

        if args.command == "unpack":
            plaintext = unpack(_read(args.package), load_key(args.key))
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(plaintext)
            sys.stdout.write(f"wrote {args.out} ({len(plaintext)} bytes)\n")
            return EXIT_OK

        if args.command == "verify":
            details = info(_read(args.package))
            unpack(_read(args.package), load_key(args.key))
            sys.stdout.write(
                f"OK - authentic and self-consistent.\n"
                f"  version   {details.version}\n"
                f"  image     {details.plain_len} bytes, CRC32 {details.plain_crc32}\n"
                f"  key id    {details.key_id}\n")
            return EXIT_OK

        if args.command == "info":
            details = info(_read(args.package))
            if args.json:
                sys.stdout.write(json.dumps(vars(details), indent=2) + "\n")
            else:
                for key, value in vars(details).items():
                    sys.stdout.write(f"{key:<12} {value}\n")
            return EXIT_OK

    except FileNotFoundError as exc:
        sys.stderr.write(f"fw-package: no such file: {exc.filename}\n")
        return EXIT_USAGE
    except (KeyError_, ValueError) as exc:
        # AuthenticationError, IntegrityError and FormatError are all ValueError.
        kind = EXIT_FAILED if isinstance(
            exc, (AuthenticationError, IntegrityError, FormatError)) else EXIT_USAGE
        sys.stderr.write(f"fw-package: {exc}\n")
        return kind

    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
