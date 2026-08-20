# fw-package

Package a firmware image so the device can tell, **before it erases anything**, whether
what it just received is real.

```
$ fw-package keygen --out key.hex
$ fw-package pack build/app.bin --key key.hex --out app.pkg --version 1.2.3
wrote app.pkg (10336 bytes)
  version   1.2.3
  image     10244 bytes, CRC32 0x3A2F91C4
  encrypted yes

$ fw-package verify app.pkg --key key.hex
OK - authentic and self-consistent.
```

## Read this before you use it

**This is symmetric authentication, not code signing.** Every device that can *verify* a
package also holds the key that can *create* one. If an attacker extracts the key from
one unit, they can build packages your whole fleet will accept.

That is the right trade for a lot of products and completely wrong for others. If your
threat model includes someone opening the box, you want an asymmetric signature —
ECDSA P-256 or Ed25519, public key in the device, private key in an HSM — so a
compromised device cannot forge an update. This tool deliberately does not pretend to be
that.

What it *is* good for: keeping the image confidential in transit and on the USB stick,
proving it wasn't corrupted or swapped between build and flash, and giving the
bootloader a version and a CRC it can act on. That covers the common case where the
alternative in the field is a bare `.bin` with a CRC32 and nothing else.

## Why it exists

Most in-house update formats are a length, a CRC32, and a hope. A CRC detects accidental
corruption and nothing else — it is trivially recomputed by anyone modifying the image.
Then somebody adds encryption, encrypts-then-checks-the-CRC-after-decrypting, and now
the bootloader is running a cipher over attacker-supplied bytes before it has any reason
to believe them.

This is the boring, correct construction, written down once:

- **Separate keys for separate jobs.** The encryption key and the MAC key are derived
  from the master key with HKDF-SHA256 and distinct info strings. Reusing one key for
  both is how two sound primitives combine into an unsound scheme.
- **Encrypt-then-MAC.** The tag covers the header *and* the ciphertext. It is verified
  before a single byte is decrypted — there's a test that asserts `decrypt()` is never
  reached on a package that fails authentication.
- **The header is authenticated too**, so the version number can't be edited to force a
  downgrade.
- **The plaintext CRC32 and length are checked after decryption**, so a package has to
  be both authentic and self-consistent to be accepted.

## Format

```
+--------------------+  0
|  header, 64 bytes  |   magic, format ver, flags, version, lengths, CRC32, key id, IV
+--------------------+  64
|  payload           |   AES-256-CBC ciphertext (or plaintext with --plain)
+--------------------+  64 + payload_len
|  tag, 32 bytes     |   HMAC-SHA256 over header || payload
+--------------------+
```

Fixed-size little-endian header, so a bootloader reads it with one struct copy and no
allocation. `fw-package info` prints every field **without the key** — a field tech can
identify a package they can't open.

### Why CBC + HMAC rather than GCM

Deliberate. The verifying side is often a bootloader with a few KB of flash and no
crypto accelerator, and CBC-decrypt plus SHA-256 are both available as small, auditable,
public-domain C implementations. GCM needs GHASH, which is either a hardware block you
may not have or a table you may not have room for. If your target has hardware AES-GCM,
use it — the construction here is chosen for portability to the constrained end, and
that's a trade-off, not a claim that GCM is worse.

## Install

```
pip install fw-package
```

## Use

```
fw-package keygen --out key.hex                    # 32 bytes from the OS CSPRNG
fw-package pack app.bin --key key.hex --out app.pkg --version 1.2.3 --key-id 1
fw-package info   app.pkg                          # no key needed
fw-package verify app.pkg --key key.hex            # full check, writes nothing
fw-package unpack app.pkg --key key.hex --out recovered.bin
```

Exit codes: `0` success, `1` the package failed verification, `2` usage error. The
distinction matters in CI — a broken command line and a forged package should not look
the same.

### Reproducible builds

```
fw-package pack app.bin --key key.hex --out app.pkg --version 1.2.3 --deterministic
```

Derives the IV from the plaintext (under a third, separate derived key) so the same
image and key always produce a byte-identical package. That is what lets you prove the
artefact you shipped is the artefact your source builds. The cost: an observer can tell
that two packages carry the same image — which, given the version number is in the clear
header anyway, is not a meaningful loss for firmware. Random IVs are the default if you
disagree.

### Authenticated but not encrypted

```
fw-package pack app.bin --key key.hex --out app.pkg --plain
```

Same tag, same header checks, payload in the clear. Useful when confidentiality isn't
required but you still want to know the image wasn't swapped.

## As a library

```python
from fw_package import load_key, pack, unpack, info

master = load_key("key.hex")
blob = pack(open("app.bin", "rb").read(), master, version=(1, 2, 3))
image = unpack(blob, master)          # raises AuthenticationError on any tampering
print(info(blob).plain_crc32)
```

## Key handling

`keygen` writes 64 hex characters and chmods `600` where the OS allows it. Hex, not
binary, because keys get emailed, pasted into ticket systems and opened in Notepad, and
a hex file survives all three.

Back it up before you ship a single unit. There is no recovery path: a device whose
bootloader holds a key you have lost can never be updated again. That is not a
limitation of this tool, it's the nature of the thing — but it is the failure mode that
actually bites people, so it's said here rather than in a footnote.

`--key-id` is stamped in the clear so a fleet can rotate keys and a bootloader can tell
which one a package was built with before trying it.

## Limitations, stated plainly

- **Symmetric only.** See the top of this README. No signing, no chain of trust, no
  per-device keys.
- **No anti-rollback.** The version is authenticated, but enforcing "never accept older
  than what's installed" is the bootloader's job and depends on your monotonic counter.
  The header gives you what you need to implement it; it doesn't implement it.
- **No reference bootloader.** This is the host-side tool. The device side is a few
  hundred lines and is deliberately yours to write, because it has to fit your flash
  layout, your watchdog and your recovery story.
- **No key management.** One file, one key. If you need rotation, escrow or an HSM,
  that's your infrastructure and this reads whatever 32 bytes you give it.
- **Not independently audited.** The primitives come from `cryptography` (which is
  audited); the way they're composed here is standard but has been reviewed by us, not
  by a third party. For a regulated product, have someone else look at it.

## Testing

```
python -m pytest
```

52 tests. The ones worth reading are the negative cases: wrong key, one flipped bit in
the payload, an edited version field in the header, a mangled tag, a truncated payload,
and a self-inconsistent package built *with* a valid key. Plus the ordering test that
asserts decryption never runs on a package that failed authentication.

## License

MIT — see [LICENSE](LICENSE).

Built by [Kyros Engineering](https://kyrosengineering.com). We do embedded firmware,
secure update paths, and bootloaders that fail safe.
