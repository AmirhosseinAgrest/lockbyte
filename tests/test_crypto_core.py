import os
import struct
from unittest.mock import patch

import pytest
from Crypto.Cipher import AES

from crypto_core import (
    AuthenticationError,
    FormatError,
    decrypt_data,
    derive_key,
    encrypt_data,
)
from file_format import MAGIC, parse_header

LEGACY_VECTOR = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b"
    "bf09f0960e4034520923d43a56871875"
    "4f01cc43605c07f832a8d1bccdd2c8757376b98f1fd2831f7ea9e0e7d0b1a670"
)
LEGACY_PASSWORD = "legacy-password"
LEGACY_PLAINTEXT = "legacy v1.0 fixture — سلام".encode("utf-8")

# Its v1.0 salt deliberately begins with the v1.1 magic.  This is a valid
# legacy container and protects the compatibility edge case in format
# detection.
LEGACY_MAGIC_COLLISION_VECTOR = bytes.fromhex(
    "4c4b4221000102030405060708090a0b0c0d0e0f1011121314151617"
    "675fb41051585cbe4f142f724a393e5842be395df4788eddc05a5dc10c"
    "76034bb78c458f5f148c09"
)


def test_v11_round_trip_and_self_describing_header():
    encrypted = encrypt_data(b"hello LockByte", "correct horse")

    assert encrypted.startswith(MAGIC)
    header = parse_header(encrypted[:64])
    assert header.version == 1
    assert header.algorithm_id == 1
    assert header.kdf_id == 1
    assert header.memory_cost_kib == 64 * 1024
    assert header.time_cost == 3
    assert header.parallelism == 1
    assert header.ciphertext_length == len(b"hello LockByte")
    assert decrypt_data(encrypted, "correct horse") == b"hello LockByte"


@pytest.mark.parametrize(
    "plaintext",
    [
        b"",
        b"A",
        "English text".encode("utf-8"),
        "فارسی".encode("utf-8"),
        "العربية".encode("utf-8"),
        "日本語".encode("utf-8"),
        "🔐🌍✨".encode("utf-8"),
        ("Unicode — LockByte שלום مرحبا 日本語 🔒 " * 200).encode("utf-8"),
    ],
)
def test_text_bytes_round_trip(plaintext):
    encrypted = encrypt_data(plaintext, "unicode-password")
    assert decrypt_data(encrypted, "unicode-password") == plaintext


def test_each_new_encryption_gets_fresh_salt_and_nonce():
    first = parse_header(encrypt_data(b"same", "password")[:64])
    second = parse_header(encrypt_data(b"same", "password")[:64])

    assert first.salt != second.salt
    assert first.nonce != second.nonce


def test_v10_fixture_remains_decryptable():
    assert decrypt_data(LEGACY_VECTOR, LEGACY_PASSWORD) == LEGACY_PLAINTEXT


def test_v10_magic_collision_remains_decryptable():
    assert decrypt_data(LEGACY_MAGIC_COLLISION_VECTOR, "p") == b"legacy collision fixture"


def test_legacy_vector_uses_the_original_parameters():
    salt = LEGACY_VECTOR[:16]
    nonce = LEGACY_VECTOR[16:28]
    tag = LEGACY_VECTOR[28:44]
    ciphertext = LEGACY_VECTOR[44:]
    cipher = AES.new(derive_key(LEGACY_PASSWORD, salt), AES.MODE_GCM, nonce=nonce)
    assert cipher.decrypt_and_verify(ciphertext, tag) == LEGACY_PLAINTEXT


def test_wrong_password_fails_without_plaintext_success():
    with pytest.raises(AuthenticationError):
        decrypt_data(encrypt_data(b"secret", "right"), "wrong")


def test_modified_ciphertext_and_tag_fail_authentication():
    encrypted = bytearray(encrypt_data(b"secret payload", "password"))
    encrypted[64] ^= 1
    with pytest.raises(AuthenticationError):
        decrypt_data(encrypted, "password")

    encrypted = bytearray(encrypt_data(b"secret payload", "password"))
    encrypted[-1] ^= 1
    with pytest.raises(AuthenticationError):
        decrypt_data(encrypted, "password")


def test_aad_rejects_metadata_changes_even_when_key_is_unchanged():
    # Hold the derived key constant so this test proves the header is AAD,
    # rather than merely observing that changed KDF parameters change the key.
    fixed_key = b"K" * 32
    with patch("crypto_core.derive_argon2id_key", return_value=fixed_key), patch(
        "crypto_core.derive_key_for_kdf", return_value=fixed_key
    ):
        encrypted = encrypt_data(b"header-protected", "password")
        modified = bytearray(encrypted)
        modified[18:22] = struct.pack(">I", 2)
        with pytest.raises(AuthenticationError):
            decrypt_data(modified, "password")


def test_modified_salt_nonce_and_authenticated_kdf_metadata_fail():
    encrypted = encrypt_data(b"header-protected", "password")
    for offset in (36, 52):  # salt and nonce, both retain valid lengths
        modified = bytearray(encrypted)
        modified[offset] ^= 1
        with pytest.raises(AuthenticationError):
            decrypt_data(modified, "password")

    # Change a valid Argon2 parameter.  The structure is still valid, so this
    # specifically exercises authenticated metadata rather than only parsing.
    modified = bytearray(encrypted)
    modified[18:22] = struct.pack(">I", 2)
    with pytest.raises(AuthenticationError):
        decrypt_data(modified, "password")


def test_malformed_header_fields_are_rejected_before_decryption():
    encrypted = encrypt_data(b"payload", "password")

    cases = []
    wrong_version = bytearray(encrypted)
    wrong_version[4] = 99
    cases.append(wrong_version)

    wrong_kdf = bytearray(encrypted)
    wrong_kdf[6] = 99
    cases.append(wrong_kdf)

    invalid_reserved = bytearray(encrypted)
    invalid_reserved[7] = 1
    cases.append(invalid_reserved)

    absurd_length = bytearray(encrypted)
    absurd_length[28:36] = b"\xff" * 8
    cases.append(absurd_length)

    invalid_memory = bytearray(encrypted)
    invalid_memory[14:18] = struct.pack(">I", 1)
    cases.append(invalid_memory)

    invalid_parallelism = bytearray(encrypted)
    invalid_parallelism[22:26] = struct.pack(">I", 99)
    cases.append(invalid_parallelism)

    for malformed in cases:
        with pytest.raises(FormatError):
            decrypt_data(malformed, "password")

    with pytest.raises(FormatError):
        decrypt_data(encrypted[:10], "password")
    with pytest.raises(FormatError):
        decrypt_data(encrypted[:-1], "password")
    with pytest.raises(FormatError):
        decrypt_data(b"", "password")
    with pytest.raises(FormatError):
        decrypt_data(os.urandom(20), "password")


def test_argon2_resource_bounds_are_enforced_before_kdf():
    encrypted = encrypt_data(b"payload", "password")
    cases = []

    high_memory = bytearray(encrypted)
    high_memory[14:18] = struct.pack(">I", 128 * 1024)
    cases.append(high_memory)

    high_time = bytearray(encrypted)
    high_time[18:22] = struct.pack(">I", 4)
    cases.append(high_time)

    high_parallelism = bytearray(encrypted)
    high_parallelism[22:26] = struct.pack(">I", 2)
    cases.append(high_parallelism)

    for malicious in cases:
        with patch("kdf.hash_secret_raw", side_effect=AssertionError("KDF invoked")) as kdf:
            with pytest.raises(FormatError):
                decrypt_data(malicious, "password")
            assert kdf.call_count == 0


def test_v11_magic_never_silently_downgrades_to_legacy():
    encrypted = bytearray(encrypt_data(b"payload", "password"))
    encrypted[4] = 2
    with pytest.raises(FormatError):
        decrypt_data(encrypted, "password")
