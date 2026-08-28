"""LockByte v1.1 encrypted-file container format.

All integers are unsigned big-endian.  The current v1.1 layout is::

    fixed header (36 bytes)
        magic                 4 bytes   b"LKB!"
        format version        1 byte    1
        encryption algorithm  1 byte    1 (AES-256-GCM)
        KDF identifier        1 byte    1 (Argon2id)
        flags                 1 byte    0 (reserved)
        header length         2 bytes   fixed header + salt + nonce
        salt length           1 byte    16
        nonce length          1 byte    12
        tag length            1 byte    16
        reserved              1 byte    0
        Argon2 memory         4 bytes   KiB
        Argon2 time cost      4 bytes   passes
        Argon2 parallelism    4 bytes   lanes
        AES key length        2 bytes   32
        ciphertext length     8 bytes   bytes, excluding the tag
    salt                  16 bytes
    nonce                 12 bytes
    ciphertext             ciphertext length bytes
    authentication tag    tag length bytes

The complete serialized header, including the salt, nonce, and length fields,
is supplied to AES-GCM as associated data.  Consequently, changing any header
byte causes authentication to fail (or is rejected during structural
validation).  The tag is stored after the ciphertext because that permits
streaming encryption while keeping one GCM authentication context for the
whole file.

The length-bearing fields are checked before Argon2id is invoked.  The format
uses a version and explicit algorithm/KDF identifiers rather than filename
extensions.  A later format version can define a different header length;
current readers reject versions they do not understand.
"""

import struct
from dataclasses import dataclass
from typing import BinaryIO, Tuple

from errors import FormatError
from kdf import (
    ARGON2ID_KDF_ID,
    ARGON2_SALT_LENGTH,
    Argon2Parameters,
    KEY_LENGTH,
)

MAGIC = b"LKB!"
FORMAT_VERSION = 1
AES_256_GCM_ALGORITHM_ID = 1

NONCE_LENGTH = 12
TAG_LENGTH = 16
FIXED_HEADER_LENGTH = 36
MAX_HEADER_LENGTH = 4096
# AES-GCM has a per-invocation plaintext/ciphertext limit of 2^39 - 256
# bytes.  v1.1 deliberately rejects larger values rather than attempting an
# unsafe nonce-reuse chunk construction.
MAX_CIPHERTEXT_LENGTH = (1 << 39) - 256

# See the module documentation for the field order.  The explicit network
# byte order makes files portable between machines.
HEADER_STRUCT = struct.Struct(">4sBBBBHBBBBIIIHQ")
assert HEADER_STRUCT.size == FIXED_HEADER_LENGTH


@dataclass(frozen=True)
class ParsedHeader:
    """Validated v1.1 metadata and the exact bytes authenticated as AAD."""

    version: int
    algorithm_id: int
    kdf_id: int
    flags: int
    header_length: int
    salt: bytes
    nonce: bytes
    tag_length: int
    memory_cost_kib: int
    time_cost: int
    parallelism: int
    key_length: int
    ciphertext_length: int
    raw: bytes

    @property
    def kdf_parameters(self) -> Argon2Parameters:
        return Argon2Parameters(
            memory_cost_kib=self.memory_cost_kib,
            time_cost=self.time_cost,
            parallelism=self.parallelism,
        )


def _validate_length(value: int, maximum: int, message: str) -> None:
    if value < 0 or value > maximum:
        raise FormatError(message)


def _validate_common_fields(values: Tuple[object, ...]) -> None:
    (
        magic,
        version,
        algorithm_id,
        kdf_id,
        flags,
        header_length,
        salt_length,
        nonce_length,
        tag_length,
        reserved,
        memory_cost_kib,
        time_cost,
        parallelism,
        key_length,
        ciphertext_length,
    ) = values

    if magic != MAGIC:
        raise FormatError("Unsupported encrypted file format.")
    if version != FORMAT_VERSION:
        raise FormatError("Unsupported LockByte file format version.")
    if algorithm_id != AES_256_GCM_ALGORITHM_ID:
        raise FormatError("Unsupported encryption algorithm.")
    if kdf_id != ARGON2ID_KDF_ID:
        raise FormatError("Unsupported key derivation function.")
    if flags != 0 or reserved != 0:
        raise FormatError("Encrypted file contains unsupported reserved fields.")
    if header_length < FIXED_HEADER_LENGTH or header_length > MAX_HEADER_LENGTH:
        raise FormatError("Encrypted file header length is invalid.")
    if salt_length != ARGON2_SALT_LENGTH:
        raise FormatError("Encrypted file salt length is invalid.")
    if nonce_length != NONCE_LENGTH:
        raise FormatError("Encrypted file nonce length is invalid.")
    if tag_length != TAG_LENGTH:
        raise FormatError("Encrypted file authentication tag length is invalid.")
    if key_length != KEY_LENGTH:
        raise FormatError("Encrypted file key length is invalid.")
    _validate_length(
        ciphertext_length,
        MAX_CIPHERTEXT_LENGTH,
        "Encrypted file ciphertext length is invalid.",
    )

    try:
        Argon2Parameters(
            memory_cost_kib=memory_cost_kib,
            time_cost=time_cost,
            parallelism=parallelism,
        ).validate()
    except ValueError as exc:
        raise FormatError("Encrypted file KDF parameters are invalid.") from exc


def parse_header(data: bytes) -> ParsedHeader:
    """Parse and validate one complete v1.1 header.

    No KDF or cipher operation occurs here.  Callers can therefore perform all
    structural checks, including the total file-size check, before expensive
    password processing.
    """
    if len(data) < FIXED_HEADER_LENGTH:
        raise FormatError("Encrypted file header is truncated.")
    try:
        values = HEADER_STRUCT.unpack(data[:FIXED_HEADER_LENGTH])
    except struct.error as exc:
        raise FormatError("Encrypted file header is malformed.") from exc

    _validate_common_fields(values)
    (
        _magic,
        version,
        algorithm_id,
        kdf_id,
        flags,
        header_length,
        salt_length,
        nonce_length,
        tag_length,
        _reserved,
        memory_cost_kib,
        time_cost,
        parallelism,
        key_length,
        ciphertext_length,
    ) = values

    expected_header_length = FIXED_HEADER_LENGTH + salt_length + nonce_length
    if header_length != expected_header_length:
        # v1.1 has no extension bytes.  The explicit length field remains in
        # the format so a future format version can extend the header safely.
        raise FormatError("Encrypted file header length does not match its fields.")
    if len(data) != header_length:
        raise FormatError("Encrypted file header is truncated or has extra data.")

    salt_start = FIXED_HEADER_LENGTH
    nonce_start = salt_start + salt_length
    return ParsedHeader(
        version=version,
        algorithm_id=algorithm_id,
        kdf_id=kdf_id,
        flags=flags,
        header_length=header_length,
        salt=data[salt_start:nonce_start],
        nonce=data[nonce_start:header_length],
        tag_length=tag_length,
        memory_cost_kib=memory_cost_kib,
        time_cost=time_cost,
        parallelism=parallelism,
        key_length=key_length,
        ciphertext_length=ciphertext_length,
        raw=data,
    )


def make_header(
    ciphertext_length: int,
    salt: bytes,
    nonce: bytes,
    parameters: Argon2Parameters,
) -> Tuple[ParsedHeader, bytes]:
    """Build a validated current-version header and its serialized bytes."""
    if len(salt) != ARGON2_SALT_LENGTH:
        raise ValueError("Salt has an invalid length.")
    if len(nonce) != NONCE_LENGTH:
        raise ValueError("Nonce has an invalid length.")
    if not isinstance(ciphertext_length, int) or not 0 <= ciphertext_length <= MAX_CIPHERTEXT_LENGTH:
        raise ValueError("Ciphertext length is invalid.")
    parameters.validate()

    header_length = FIXED_HEADER_LENGTH + len(salt) + len(nonce)
    fixed = HEADER_STRUCT.pack(
        MAGIC,
        FORMAT_VERSION,
        AES_256_GCM_ALGORITHM_ID,
        ARGON2ID_KDF_ID,
        0,
        header_length,
        len(salt),
        len(nonce),
        TAG_LENGTH,
        0,
        parameters.memory_cost_kib,
        parameters.time_cost,
        parameters.parallelism,
        KEY_LENGTH,
        ciphertext_length,
    )
    raw = fixed + salt + nonce
    return parse_header(raw), raw


def _read_exact(stream: BinaryIO, size: int, description: str) -> bytes:
    if size < 0:
        raise FormatError("Encrypted file contains an invalid length.")
    chunks = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise FormatError("Encrypted file is truncated.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_header(stream: BinaryIO) -> ParsedHeader:
    """Read and validate a v1.1 header at the stream's current position."""
    fixed = _read_exact(stream, FIXED_HEADER_LENGTH, "header")
    try:
        values = HEADER_STRUCT.unpack(fixed)
    except struct.error as exc:
        raise FormatError("Encrypted file header is malformed.") from exc
    _validate_common_fields(values)
    header_length = values[5]
    remaining = header_length - FIXED_HEADER_LENGTH
    raw = fixed + _read_exact(stream, remaining, "header")
    return parse_header(raw)
