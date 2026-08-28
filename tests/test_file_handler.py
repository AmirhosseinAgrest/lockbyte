import hashlib
import os
from io import BytesIO
from pathlib import Path

import pytest

from crypto_core import AuthenticationError, decrypt_stream, encrypt_stream
from file_handler import decrypt_file, encrypt_file, get_output_path, write_file

LEGACY_VECTOR = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b"
    "bf09f0960e4034520923d43a56871875"
    "4f01cc43605c07f832a8d1bccdd2c8757376b98f1fd2831f7ea9e0e7d0b1a670"
)


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"plain text file\n",
        b"%PDF-1.7\x00binary-looking-pdf\xff",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(range(256)),
        b"PK\x03\x04" + bytes(range(256)) * 4,
        bytes(range(256)) * 32,
        os.urandom(8192),
    ],
)
def test_binary_file_round_trip(tmp_path, content):
    source = tmp_path / "input.bin"
    encrypted = tmp_path / "encrypted.lockbyte"
    restored = tmp_path / "restored.bin"
    source.write_bytes(content)

    assert encrypt_file(source, "file-password", encrypted) == str(encrypted)
    assert decrypt_file(encrypted, "file-password", restored) == str(restored)
    assert restored.read_bytes() == content
    assert hashlib.sha256(restored.read_bytes()).digest() == hashlib.sha256(content).digest()


def test_large_file_streams_in_chunks_and_round_trips(tmp_path):
    # This is large enough to make whole-file buffering observable in a real
    # implementation, while keeping the test suitable for CI.
    content = (bytes(range(256)) * 32768) + (b"large-file-tail" * 1000)
    source = tmp_path / "large.bin"
    encrypted = tmp_path / "large.lockbyte"
    restored = tmp_path / "large.restored"
    source.write_bytes(content)

    encrypt_file(source, "large-password", encrypted, chunk_size=4096)
    decrypt_file(encrypted, "large-password", restored, chunk_size=4096)

    assert restored.stat().st_size == len(content)
    assert hashlib.sha256(restored.read_bytes()).hexdigest() == hashlib.sha256(content).hexdigest()


class ChunkGuardReader(BytesIO):
    """Fail if production code asks a stream for all data at once."""

    def __init__(self, value, maximum):
        super().__init__(value)
        self.maximum = maximum
        self.requests = []

    def read(self, size=-1):
        self.requests.append(size)
        if size < 0 or size > self.maximum:
            raise AssertionError(f"unbounded read requested: {size}")
        return super().read(size)


class ChunkGuardWriter(BytesIO):
    def __init__(self, maximum):
        super().__init__()
        self.maximum = maximum
        self.writes = []

    def write(self, value):
        self.writes.append(len(value))
        # Header and tag are naturally smaller than a data chunk.  No write
        # should contain the complete test payload.
        if len(value) > self.maximum:
            raise AssertionError(f"oversized write requested: {len(value)}")
        return super().write(value)


def test_stream_api_never_reads_or_writes_whole_payload():
    content = b"0123456789abcdef" * 10000
    chunk_size = 1024
    source = ChunkGuardReader(content, chunk_size)
    encrypted_output = ChunkGuardWriter(chunk_size)

    encrypt_stream(source, encrypted_output, "stream-password", len(content), chunk_size)
    assert max(source.requests) <= chunk_size
    assert max(encrypted_output.writes) <= chunk_size

    encrypted_output.seek(0)
    decrypted_output = ChunkGuardWriter(chunk_size)
    decrypt_stream(
        encrypted_output,
        decrypted_output,
        "stream-password",
        encrypted_size=len(encrypted_output.getvalue()),
        chunk_size=chunk_size,
    )
    assert decrypted_output.getvalue() == content
    assert max(decrypted_output.writes) <= chunk_size


def test_legacy_v10_file_fixture_is_decryptable(tmp_path):
    encrypted = tmp_path / "legacy.encrypted"
    restored = tmp_path / "legacy.out"
    encrypted.write_bytes(LEGACY_VECTOR)

    decrypt_file(encrypted, "legacy-password", restored)
    assert restored.read_bytes() == "legacy v1.0 fixture — سلام".encode("utf-8")


def test_failed_decryption_removes_temporary_plaintext(tmp_path):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "source.encrypted"
    destination = tmp_path / "secret.out"
    source.write_bytes(b"do not publish this plaintext" * 100)
    encrypt_file(source, "right-password", encrypted)

    with pytest.raises(AuthenticationError):
        decrypt_file(encrypted, "wrong-password", destination, chunk_size=32)

    assert not destination.exists()
    assert not list(tmp_path.glob(f".{destination.name}.*.tmp"))


def test_outputs_are_not_silently_overwritten(tmp_path):
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "encrypted.bin"
    source.write_bytes(b"data")
    encrypt_file(source, "password", encrypted)
    original = encrypted.read_bytes()

    with pytest.raises(FileExistsError):
        encrypt_file(source, "password", encrypted)
    assert encrypted.read_bytes() == original

    with pytest.raises(FileExistsError):
        write_file(encrypted, b"replacement")
    assert encrypted.read_bytes() == original


def test_default_output_name_keeps_original_v10_convention(tmp_path):
    source = tmp_path / "report.pdf"
    source.write_bytes(b"pdf")
    assert get_output_path(source, ".encrypted") == str(tmp_path / "report.encrypted.pdf")
