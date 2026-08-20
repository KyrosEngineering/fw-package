"""Tests for fw-package.

The security-relevant ones are the negative tests: every way a package can be
wrong must be rejected, and rejected before anything is decrypted.
"""

import os

import pytest

from fw_package import (
    AuthenticationError,
    FormatError,
    Header,
    IntegrityError,
    crc32,
    generate_key,
    info,
    load_key,
    pack,
    parse_version,
    unpack,
    verify,
)
from fw_package.cli import main
from fw_package.crypto import (
    KeyError_,
    deterministic_iv,
    encryption_key,
    mac_key,
)
from fw_package.format import HEADER_SIZE, TAG_SIZE

IMAGE = bytes(range(256)) * 40 + b"\x00\x0d\x0a\xff"     # 10 244 bytes
KEY = bytes(range(32))
OTHER_KEY = bytes(range(32, 64))


# --------------------------------------------------------------------------
# Round trip
# --------------------------------------------------------------------------

def test_round_trip_recovers_the_exact_image():
    assert unpack(pack(IMAGE, KEY), KEY) == IMAGE


def test_round_trip_for_awkward_lengths():
    for length in (1, 15, 16, 17, 4095, 4096, 4097):
        image = os.urandom(length)
        assert unpack(pack(image, KEY), KEY) == image


def test_plain_mode_still_authenticates():
    blob = pack(IMAGE, KEY, encrypted=False)
    assert info(blob).encrypted is False
    assert unpack(blob, KEY) == IMAGE
    with pytest.raises(AuthenticationError):
        unpack(blob, OTHER_KEY)


def test_plaintext_is_not_visible_in_an_encrypted_package():
    marker = b"SECRET-CALIBRATION-TABLE"
    blob = pack(marker * 20, KEY)
    assert marker not in blob


def test_plaintext_is_visible_in_plain_mode_as_documented():
    marker = b"NOT-A-SECRET"
    assert marker in pack(marker * 20, KEY, encrypted=False)


def test_empty_image_is_refused():
    with pytest.raises(ValueError, match="empty image"):
        pack(b"", KEY)


def test_total_size_is_header_plus_payload_plus_tag():
    blob = pack(IMAGE, KEY)
    details = info(blob)
    assert len(blob) == HEADER_SIZE + details.payload_len + TAG_SIZE
    assert details.total_size == len(blob)


# --------------------------------------------------------------------------
# Header
# --------------------------------------------------------------------------

def test_header_carries_version_and_key_id():
    details = info(pack(IMAGE, KEY, version=(1, 2, 3), key_id=7))
    assert details.version == "1.2.3"
    assert details.key_id == 7


def test_header_records_the_plaintext_crc_and_length():
    details = info(pack(IMAGE, KEY))
    assert details.plain_len == len(IMAGE)
    assert details.plain_crc32 == f"0x{crc32(IMAGE):08X}"


def test_info_needs_no_key():
    """A field tech should be able to identify a package without holding secrets."""
    assert info(pack(IMAGE, KEY, version=(4, 5, 6))).version == "4.5.6"


def test_header_is_exactly_64_bytes():
    assert len(Header().pack()) == 64


def test_version_component_over_16_bits_is_refused():
    with pytest.raises(FormatError, match="out of range"):
        Header(version=(1, 2, 70000)).pack()


@pytest.mark.parametrize("text,expected", [
    ("1.2.3", (1, 2, 3)), ("0.0.0", (0, 0, 0)), ("10.20.30", (10, 20, 30)),
])
def test_parse_version(text, expected):
    assert parse_version(text) == expected


@pytest.mark.parametrize("text", ["1.2", "1.2.3.4", "a.b.c", "1.2.-3", ""])
def test_parse_version_rejects_junk(text):
    with pytest.raises(ValueError):
        parse_version(text)


def test_not_a_package_is_reported_clearly():
    with pytest.raises(FormatError, match="bad magic"):
        info(b"MZ\x90\x00" + b"\x00" * 200)


def test_truncated_header_is_reported_clearly():
    with pytest.raises(FormatError, match="truncated header"):
        info(b"KFWP\x01\x00")


def test_declared_length_must_match_the_file():
    blob = pack(IMAGE, KEY)
    with pytest.raises(FormatError, match="length mismatch"):
        unpack(blob[:-1], KEY)


# --------------------------------------------------------------------------
# Tamper resistance - the tests that matter
# --------------------------------------------------------------------------

def test_wrong_key_is_rejected():
    with pytest.raises(AuthenticationError):
        unpack(pack(IMAGE, KEY), OTHER_KEY)


def test_a_single_flipped_bit_in_the_payload_is_rejected():
    blob = bytearray(pack(IMAGE, KEY))
    blob[HEADER_SIZE + 100] ^= 0x01
    with pytest.raises(AuthenticationError):
        unpack(bytes(blob), KEY)


def test_tampering_with_the_version_in_the_header_is_rejected():
    """The tag covers the header, so a downgrade attack doesn't get past it."""
    blob = bytearray(pack(IMAGE, KEY, version=(1, 0, 0)))
    blob[8] = 0x00                       # version_major -> 0
    with pytest.raises(AuthenticationError):
        unpack(bytes(blob), KEY)


def test_tampering_with_the_tag_is_rejected():
    blob = bytearray(pack(IMAGE, KEY))
    blob[-1] ^= 0xFF
    with pytest.raises(AuthenticationError):
        unpack(bytes(blob), KEY)


def test_truncated_payload_is_rejected():
    blob = pack(IMAGE, KEY)
    forged = blob[:HEADER_SIZE + 32] + blob[-TAG_SIZE:]
    with pytest.raises((AuthenticationError, FormatError)):
        unpack(forged, KEY)


def test_authentication_happens_before_decryption(monkeypatch):
    """A forged package must never reach the cipher."""
    from fw_package import crypto

    called = []
    real_decrypt = crypto.decrypt
    monkeypatch.setattr(
        crypto, "decrypt",
        lambda *a, **k: (called.append(1), real_decrypt(*a, **k))[1])

    blob = bytearray(pack(IMAGE, KEY))
    blob[HEADER_SIZE + 5] ^= 0x80
    with pytest.raises(AuthenticationError):
        unpack(bytes(blob), KEY)
    assert called == [], "decrypt() ran on a package that failed authentication"


def test_crc_mismatch_is_caught_even_when_the_tag_is_valid():
    """Belt and braces: a self-inconsistent package built with a valid key."""
    from fw_package import crypto
    from fw_package.format import FLAG_ENCRYPTED

    iv = b"\x11" * 16
    payload = crypto.encrypt(KEY, iv, IMAGE)
    header = Header(version=(1, 0, 0), flags=FLAG_ENCRYPTED,
                    payload_len=len(payload), plain_len=len(IMAGE),
                    plain_crc32=0xDEADBEEF, iv=iv)          # deliberately wrong
    header_bytes = header.pack()
    blob = header_bytes + payload + crypto.compute_tag(KEY, header_bytes, payload)

    with pytest.raises(IntegrityError, match="CRC32"):
        unpack(blob, KEY)


def test_declared_plain_length_mismatch_is_caught():
    from fw_package import crypto
    from fw_package.format import FLAG_ENCRYPTED

    iv = b"\x22" * 16
    payload = crypto.encrypt(KEY, iv, IMAGE)
    header = Header(version=(1, 0, 0), flags=FLAG_ENCRYPTED,
                    payload_len=len(payload), plain_len=len(IMAGE) + 1,
                    plain_crc32=crc32(IMAGE), iv=iv)
    header_bytes = header.pack()
    blob = header_bytes + payload + crypto.compute_tag(KEY, header_bytes, payload)

    with pytest.raises(IntegrityError, match="length"):
        unpack(blob, KEY)


# --------------------------------------------------------------------------
# Key handling
# --------------------------------------------------------------------------

def test_encryption_and_mac_keys_are_different():
    """One key for two jobs is how sound primitives become an unsound scheme."""
    assert encryption_key(KEY) != mac_key(KEY)
    assert encryption_key(KEY) != KEY
    assert mac_key(KEY) != KEY


def test_derived_keys_are_stable_for_the_same_master():
    assert encryption_key(KEY) == encryption_key(bytes(range(32)))


def test_generate_key_is_32_bytes_and_not_repeating():
    a, b = generate_key(), generate_key()
    assert len(a) == 32 and a != b


def test_load_key_accepts_hex_with_whitespace(tmp_path):
    path = tmp_path / "k.hex"
    path.write_text(KEY.hex() + "\n", encoding="ascii")
    assert load_key(path) == KEY


def test_load_key_accepts_a_0x_prefix(tmp_path):
    path = tmp_path / "k.hex"
    path.write_text("0x" + KEY.hex(), encoding="ascii")
    assert load_key(path) == KEY


def test_load_key_accepts_raw_binary(tmp_path):
    path = tmp_path / "k.bin"
    path.write_bytes(KEY)
    assert load_key(path) == KEY


def test_load_key_rejects_the_wrong_size_with_a_useful_message(tmp_path):
    path = tmp_path / "k.hex"
    path.write_text("abcd", encoding="ascii")
    with pytest.raises(KeyError_, match="keygen"):
        load_key(path)


def test_short_master_key_is_refused():
    with pytest.raises(KeyError_, match="must be 32 bytes"):
        encryption_key(b"tooshort")


# --------------------------------------------------------------------------
# Determinism
# --------------------------------------------------------------------------

def test_deterministic_packing_is_byte_identical():
    a = pack(IMAGE, KEY, version=(1, 2, 3), deterministic=True)
    b = pack(IMAGE, KEY, version=(1, 2, 3), deterministic=True)
    assert a == b


def test_random_packing_differs_between_runs():
    assert pack(IMAGE, KEY) != pack(IMAGE, KEY)


def test_deterministic_iv_changes_with_the_image():
    assert deterministic_iv(KEY, IMAGE) != deterministic_iv(KEY, IMAGE + b"\x00")


def test_deterministic_iv_changes_with_the_key():
    assert deterministic_iv(KEY, IMAGE) != deterministic_iv(OTHER_KEY, IMAGE)


def test_explicit_iv_gives_a_reproducible_test_vector():
    iv = bytes(range(16))
    assert pack(IMAGE, KEY, iv=iv) == pack(IMAGE, KEY, iv=iv)
    assert info(pack(IMAGE, KEY, iv=iv)).iv == iv.hex()


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

@pytest.fixture
def workspace(tmp_path):
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="ascii")
    image = tmp_path / "app.bin"
    image.write_bytes(IMAGE)
    return tmp_path, key, image


def test_cli_full_cycle(workspace, capsys):
    tmp, key, image = workspace
    pkg = tmp / "app.pkg"
    out = tmp / "recovered.bin"

    assert main(["pack", str(image), "--key", str(key), "--out", str(pkg),
                 "--version", "1.2.3"]) == 0
    assert main(["verify", str(pkg), "--key", str(key)]) == 0
    assert main(["unpack", str(pkg), "--key", str(key), "--out", str(out)]) == 0
    assert out.read_bytes() == IMAGE
    assert "1.2.3" in capsys.readouterr().out


def test_cli_verify_fails_on_a_tampered_package(workspace, capsys):
    tmp, key, image = workspace
    pkg = tmp / "app.pkg"
    main(["pack", str(image), "--key", str(key), "--out", str(pkg)])

    blob = bytearray(pkg.read_bytes())
    blob[HEADER_SIZE + 10] ^= 0x01
    pkg.write_bytes(bytes(blob))

    assert main(["verify", str(pkg), "--key", str(key)]) == 1
    assert "does not match" in capsys.readouterr().err


def test_cli_keygen_refuses_to_clobber(workspace, capsys):
    tmp, key, _ = workspace
    assert main(["keygen", "--out", str(key)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert main(["keygen", "--out", str(key), "--force"]) == 0


def test_cli_keygen_output_loads_back(tmp_path):
    key = tmp_path / "new.hex"
    assert main(["keygen", "--out", str(key)]) == 0
    assert len(load_key(key)) == 32


def test_cli_info_json(workspace, capsys):
    import json
    tmp, key, image = workspace
    pkg = tmp / "app.pkg"
    main(["pack", str(image), "--key", str(key), "--out", str(pkg),
          "--version", "2.0.1", "--key-id", "3"])
    capsys.readouterr()

    assert main(["info", str(pkg), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.0.1"
    assert payload["key_id"] == 3
    assert payload["encrypted"] is True


def test_cli_missing_file(tmp_path, capsys):
    assert main(["info", str(tmp_path / "nope.pkg")]) == 2
    assert "no such file" in capsys.readouterr().err


def test_cli_bad_version_is_a_usage_error(workspace, capsys):
    tmp, key, image = workspace
    assert main(["pack", str(image), "--key", str(key),
                 "--out", str(tmp / "x.pkg"), "--version", "1.2"]) == 2
    assert "MAJOR.MINOR.PATCH" in capsys.readouterr().err


def test_verify_returns_info_on_success():
    assert verify(pack(IMAGE, KEY, version=(9, 9, 9)), KEY).version == "9.9.9"
