# LockByte v1.0 container format

This document describes the binary format emitted by LockByte. The
application version and the container version are independent.
New encryption currently writes this v1.0 layout.

The format is independent of the encrypted file's name or extension. All
multi-byte integer fields use unsigned big-endian (network) byte order.

## Layout

A v1.0 container is:

```text
fixed header (36 bytes)
salt (16 bytes)
nonce (12 bytes)
ciphertext (ciphertext_length bytes)
authentication tag (16 bytes)
```

The fixed header is packed as `>4sBBBBHBBBBIIIHQ`:

| Offset | Size | Field | Current value/meaning |
|---:|---:|---|---|
| 0 | 4 | Magic | ASCII `LKB!` |
| 4 | 1 | Format version | `1` for LockByte v1.0 |
| 5 | 1 | Encryption algorithm | `1` = AES-256-GCM |
| 6 | 1 | KDF identifier | `1` = Argon2id |
| 7 | 1 | Flags | `0`; reserved for a future version |
| 8 | 2 | Header length | `64` for the current layout |
| 10 | 1 | Salt length | `16` |
| 11 | 1 | Nonce length | `12` |
| 12 | 1 | Tag length | `16` |
| 13 | 1 | Reserved | `0` |
| 14 | 4 | Argon2 memory cost | KiB; default `65536` |
| 18 | 4 | Argon2 time cost | passes; default `3` |
| 22 | 4 | Argon2 parallelism | lanes; default `1` |
| 26 | 2 | AES key length | `32` bytes |
| 28 | 8 | Ciphertext length | bytes, excluding the tag |

The fixed header is followed by the variable salt and nonce fields, so the
current header length is `36 + 16 + 12 = 64` bytes. The explicit header-length
field and format-version field permit a future version to add fields without
making the current parser guess where ciphertext begins. Current readers
reject unknown versions and reject extension bytes in version 1 rather than
silently assigning them a meaning.

The current parser also enforces these limits before doing password work:

- salt length is exactly 16 bytes;
- nonce length is exactly 12 bytes;
- tag length is exactly 16 bytes;
- key length is exactly 32 bytes;
- flags and reserved fields are zero;
- Argon2 memory is between 8 MiB and 64 MiB;
- Argon2 time cost is between 1 and 3;
- Argon2 parallelism is exactly 1 and is compatible with the memory cost; and
- ciphertext length is a non-negative value no larger than the AES-GCM
  per-invocation limit `2^39 - 256` bytes, and must make the actual file size
  exactly `header_length + ciphertext_length + tag_length`.

These checks reject truncated headers, absurd lengths, unsupported algorithms,
unsupported KDF identifiers, and unreasonable KDF resource requests before
Argon2id is invoked.

## Cryptographic processing

For new encryption:

1. The application obtains a 16-byte salt and 12-byte nonce from the operating
   system CSPRNG.
2. Argon2id derives a 32-byte key from the UTF-8 password, the salt, and the
   parameters in the header.
3. AES-256-GCM is initialized with that key and nonce.
4. The exact serialized header bytes, including all metadata, salt, nonce, and
   ciphertext length, are supplied to GCM as associated data.
5. The plaintext is passed incrementally through one GCM encryption context.
6. The resulting ciphertext is followed by the 16-byte GCM authentication tag.

The complete header is therefore authenticated along with the complete
ciphertext. A changed salt, nonce, algorithm/KDF identifier, KDF parameter,
length, reserved field, or any other header byte cannot be accepted with the
original tag. The tag is written after ciphertext so file encryption can stay
streaming; it still authenticates the entire operation.

Decryption checks the header and exact total file length before deriving a key.
It then supplies the same header as associated data, decrypts incrementally,
and verifies the final tag. Plaintext is considered successful only after that
verification. File callers keep the incremental plaintext in a private
temporary file and delete it if verification fails.

## Legacy v1.0.0 detection

LockByte v1.0.0 (application version) had no magic or version field. Its exact
byte layout was:

```text
salt (16 bytes) || nonce (12 bytes) || tag (16 bytes) || ciphertext
```

The legacy key is PBKDF2-HMAC-SHA256 with 100,000 iterations and a 32-byte
output. A decrypt operation checks for the v1.0 magic `LKB!` first. A valid
v1.0 container is never downgraded after authentication fails. If a value
starts with the magic but fails structural v1.0 parsing, LockByte may try the
legacy interpretation to account for the rare case where a v1.0.0 random salt
starts with `LKB!`; the legacy result is accepted only after its own GCM tag
verifies with the supplied password. Thus malformed v1.0 data cannot be
accepted merely by triggering fallback. If the magic is absent, the input is
validated as a legacy container and decrypted with the unchanged v1.0.0
parameters. Because v1.0.0 has no marker, a legacy value and its originating
file/text use the same detection path. New encryption never emits the legacy
layout.
