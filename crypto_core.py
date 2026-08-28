"""LockByte cryptographic primitives and version dispatch.

New encryption always uses the v1.1 container: Argon2id derives a 32-byte
key and one AES-256-GCM context authenticates the complete header and payload.
The legacy functions below are deliberately isolated so v1.0 files retain
exactly their original PBKDF2 and salt/nonce/tag layout.
"""

import io
from typing import Any, BinaryIO, Iterator, Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from errors import AuthenticationError, FormatError
from file_format import (
    MAGIC,
    MAX_CIPHERTEXT_LENGTH,
    NONCE_LENGTH,
    TAG_LENGTH,
    ParsedHeader,
    make_header,
    read_header,
)
from kdf import (
    DEFAULT_ARGON2ID_PARAMETERS,
    LEGACY_PBKDF2_ITERATIONS,
    LEGACY_SALT_LENGTH,
    Argon2Parameters,
    derive_argon2id_key,
    derive_key_for_kdf,
    derive_legacy_key,
)

# v1.0 used a 12-byte nonce and a 16-byte GCM tag, even though the format did
# not record those lengths.  Keep these constants explicit for compatibility.
LEGACY_NONCE_LENGTH = 12
LEGACY_TAG_LENGTH = 16
LEGACY_OVERHEAD = LEGACY_SALT_LENGTH + LEGACY_NONCE_LENGTH + LEGACY_TAG_LENGTH
DEFAULT_CHUNK_SIZE = 1024 * 1024

# Re-export the old public helper name.  Its semantics must remain PBKDF2,
# since callers may use it to inspect or reproduce v1.0 ciphertext.
def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a v1.0 PBKDF2-HMAC-SHA256 key (100,000 iterations)."""
    return derive_legacy_key(password, salt)


def _read_exact(stream: BinaryIO, size: int, description: str) -> bytes:
    if size < 0:
        raise FormatError("Encrypted data contains an invalid length.")
    chunks = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise FormatError("Encrypted data is truncated.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _iter_stream_chunks(
    stream: BinaryIO,
    size: int,
    chunk_size: int,
) -> Iterator[bytes]:
    """Yield at most ``size`` bytes at a time without whole-file buffering."""
    if chunk_size <= 0:
        raise ValueError("Chunk size must be positive.")
    remaining = size
    while remaining:
        chunk = stream.read(min(chunk_size, remaining))
        if not chunk:
            raise FormatError("Input file changed or is truncated.")
        remaining -= len(chunk)
        yield chunk


def _new_v11_cipher(
    password: str,
    header: ParsedHeader,
) -> Any:
    key = derive_key_for_kdf(
        password,
        header.salt,
        header.kdf_id,
        header.kdf_parameters,
    )
    cipher = AES.new(key, AES.MODE_GCM, nonce=header.nonce)
    # Authenticate every serialized header byte, not just the algorithm name.
    cipher.update(header.raw)
    return cipher


def _new_v11_header(
    password: str,
    ciphertext_length: int,
    parameters: Argon2Parameters = DEFAULT_ARGON2ID_PARAMETERS,
) -> Tuple[ParsedHeader, bytes, Any]:
    salt = get_random_bytes(16)
    nonce = get_random_bytes(NONCE_LENGTH)
    header, raw = make_header(ciphertext_length, salt, nonce, parameters)
    key = derive_argon2id_key(password, salt, parameters)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(raw)
    return header, raw, cipher


def encrypt_stream(
    source: BinaryIO,
    destination: BinaryIO,
    password: str,
    plaintext_length: int,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    parameters: Argon2Parameters = DEFAULT_ARGON2ID_PARAMETERS,
) -> int:
    """Encrypt a stream into a v1.1 container using one GCM operation.

    ``plaintext_length`` is placed in the authenticated header.  The caller
    should obtain it from a trusted file descriptor (``fstat`` for a regular
    file), and the function additionally detects short input.  It never reads
    more than ``chunk_size`` plaintext bytes at once.

    Returns the number of bytes written to ``destination``.
    """
    if not isinstance(plaintext_length, int) or plaintext_length < 0:
        raise ValueError("Plaintext length must be a non-negative integer.")
    header, raw, cipher = _new_v11_header(password, plaintext_length, parameters)
    destination.write(raw)
    for chunk in _iter_stream_chunks(source, plaintext_length, chunk_size):
        destination.write(cipher.encrypt(chunk))
    destination.write(cipher.digest())
    return header.header_length + plaintext_length + TAG_LENGTH


def _stream_size(source: BinaryIO) -> int:
    try:
        current = source.tell()
        source.seek(0, io.SEEK_END)
        size = source.tell()
        source.seek(current, io.SEEK_SET)
    except (AttributeError, OSError, io.UnsupportedOperation) as exc:
        raise ValueError("Encrypted stream size is required.") from exc
    return size


def _clear_output_after_failure(destination: BinaryIO) -> None:
    """Best-effort clearing for seekable stream callers.

    File-path decryption uses a private temporary file and removes it in its
    caller regardless.  Clearing here also prevents a BytesIO caller from
    accidentally observing partial plaintext after a failed verification.
    """
    try:
        destination.seek(0)
        destination.truncate(0)
    except (AttributeError, OSError, io.UnsupportedOperation):
        # A non-seekable destination must be protected by the caller with a
        # temporary file; there is no safe way to retract bytes from a pipe.
        pass


def _verify_or_raise(cipher: Any, tag: bytes, destination: BinaryIO) -> None:
    try:
        cipher.verify(tag)
    except ValueError as exc:
        _clear_output_after_failure(destination)
        raise AuthenticationError(
            "Decryption failed: authentication failed. The password may be "
            "incorrect or the encrypted data may have been modified."
        ) from exc


def _decrypt_v11_stream(
    source: BinaryIO,
    destination: BinaryIO,
    password: str,
    encrypted_size: int,
    chunk_size: int,
) -> int:
    header = read_header(source)
    expected_size = header.header_length + header.ciphertext_length + header.tag_length
    if encrypted_size != expected_size:
        raise FormatError("Encrypted file length does not match its header.")

    cipher = _new_v11_cipher(password, header)
    for chunk in _iter_stream_chunks(source, header.ciphertext_length, chunk_size):
        destination.write(cipher.decrypt(chunk))
    tag = _read_exact(source, header.tag_length, "authentication tag")
    _verify_or_raise(cipher, tag, destination)
    return header.ciphertext_length


def _decrypt_legacy_stream(
    source: BinaryIO,
    destination: BinaryIO,
    password: str,
    encrypted_size: int,
    chunk_size: int,
) -> int:
    if encrypted_size < LEGACY_OVERHEAD:
        raise FormatError("Legacy encrypted data is truncated.")

    source.seek(0)
    salt = _read_exact(source, LEGACY_SALT_LENGTH, "legacy salt")
    nonce = _read_exact(source, LEGACY_NONCE_LENGTH, "legacy nonce")
    tag = _read_exact(source, LEGACY_TAG_LENGTH, "legacy authentication tag")
    ciphertext_length = encrypted_size - LEGACY_OVERHEAD
    if ciphertext_length > MAX_CIPHERTEXT_LENGTH:
        raise FormatError("Legacy encrypted data is too large for AES-GCM.")
    key = derive_legacy_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    for chunk in _iter_stream_chunks(source, ciphertext_length, chunk_size):
        destination.write(cipher.decrypt(chunk))
    _verify_or_raise(cipher, tag, destination)
    return ciphertext_length


def decrypt_stream(
    source: BinaryIO,
    destination: BinaryIO,
    password: str,
    encrypted_size: Optional[int] = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> int:
    """Auto-detect and decrypt a v1.1 or legacy v1.0 stream.

    The destination receives plaintext before the final GCM tag is checked;
    callers handling files must therefore use a temporary destination and
    publish it only after this function returns successfully.
    """
    if encrypted_size is None:
        encrypted_size = _stream_size(source)
    if not isinstance(encrypted_size, int) or encrypted_size < 0:
        raise ValueError("Encrypted stream size must be a non-negative integer.")
    source.seek(0)
    prefix = source.read(len(MAGIC))
    source.seek(0)
    if prefix == MAGIC:
        try:
            return _decrypt_v11_stream(
                source, destination, password, encrypted_size, chunk_size
            )
        except AuthenticationError:
            # A structurally valid v1.1 file must never be downgraded after
            # authentication fails.
            _clear_output_after_failure(destination)
            raise
        except FormatError as modern_error:
            # v1.0 has no marker.  A random legacy salt can very rarely start
            # with the v1.1 magic.  Preserve that legacy file by accepting the
            # legacy interpretation only if its own GCM tag authenticates.
            # An attacker cannot turn malformed v1.1 input into successful
            # plaintext through this path without a valid legacy tag/password.
            _clear_output_after_failure(destination)
            source.seek(0)
            try:
                return _decrypt_legacy_stream(
                    source, destination, password, encrypted_size, chunk_size
                )
            except (FormatError, AuthenticationError):
                _clear_output_after_failure(destination)
                raise modern_error

    try:
        return _decrypt_legacy_stream(
            source, destination, password, encrypted_size, chunk_size
        )
    except (FormatError, AuthenticationError):
        _clear_output_after_failure(destination)
        raise


def encrypt_data(
    plaintext: bytes,
    password: str,
    parameters: Argon2Parameters = DEFAULT_ARGON2ID_PARAMETERS,
) -> bytes:
    """Encrypt bytes as a new v1.1 container.

    This convenience API necessarily returns the complete result in memory and
    is intended for text and other small values.  Use :func:`encrypt_stream`
    through ``file_handler.encrypt_file`` for files.
    """
    if not isinstance(plaintext, (bytes, bytearray, memoryview)):
        raise TypeError("Plaintext must be bytes.")
    plaintext_bytes = bytes(plaintext)
    source = io.BytesIO(plaintext_bytes)
    destination = io.BytesIO()
    encrypt_stream(
        source,
        destination,
        password,
        len(plaintext_bytes),
        chunk_size=DEFAULT_CHUNK_SIZE,
        parameters=parameters,
    )
    return destination.getvalue()


def _decrypt_legacy_data(encrypted_data: bytes, password: str) -> bytes:
    if len(encrypted_data) < LEGACY_OVERHEAD:
        raise FormatError("Legacy encrypted data is truncated.")
    if len(encrypted_data) - LEGACY_OVERHEAD > MAX_CIPHERTEXT_LENGTH:
        raise FormatError("Legacy encrypted data is too large for AES-GCM.")
    salt = encrypted_data[:LEGACY_SALT_LENGTH]
    nonce_start = LEGACY_SALT_LENGTH
    nonce = encrypted_data[nonce_start:nonce_start + LEGACY_NONCE_LENGTH]
    tag_start = nonce_start + LEGACY_NONCE_LENGTH
    tag = encrypted_data[tag_start:tag_start + LEGACY_TAG_LENGTH]
    ciphertext = encrypted_data[LEGACY_OVERHEAD:]
    key = derive_legacy_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise AuthenticationError(
            "Decryption failed: authentication failed. The password may be "
            "incorrect or the encrypted data may have been modified."
        ) from exc
    return plaintext


def decrypt_data(encrypted_data: bytes, password: str) -> bytes:
    """Decrypt a v1.1 container or the exact LockByte v1.0 byte layout."""
    if not isinstance(encrypted_data, (bytes, bytearray, memoryview)):
        raise TypeError("Encrypted data must be bytes.")
    encrypted_bytes = bytes(encrypted_data)
    if encrypted_bytes[:len(MAGIC)] == MAGIC:
        source = io.BytesIO(encrypted_bytes)
        destination = io.BytesIO()
        decrypt_stream(
            source,
            destination,
            password,
            encrypted_size=len(encrypted_bytes),
        )
        return destination.getvalue()
    return _decrypt_legacy_data(encrypted_bytes, password)


__all__ = [
    "AuthenticationError",
    "FormatError",
    "Argon2Parameters",
    "DEFAULT_ARGON2ID_PARAMETERS",
    "LEGACY_PBKDF2_ITERATIONS",
    "derive_key",
    "derive_argon2id_key",
    "encrypt_data",
    "decrypt_data",
    "encrypt_stream",
    "decrypt_stream",
]
