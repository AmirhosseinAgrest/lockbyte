"""Application operations shared by interactive and command-line modes.

This layer orchestrates encryption and decryption.  It does not implement
cryptography; it calls ``crypto_core`` and ``file_handler``.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional, Union

from crypto_core import decrypt_data, encrypt_data
from errors import PasswordError, TextDecodingError
from file_handler import (
    decrypt_file as _decrypt_file,
    encrypt_file as _encrypt_file,
    get_decrypted_output_path,
    get_output_path,
    write_file,
)

PathLike = Union[str, os.PathLike]


def _require_encryption_password(password: str) -> None:
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    if password == "":
        raise PasswordError("Password cannot be empty.")


def encrypt_text(plaintext: str, password: str) -> bytes:
    """Encrypt Unicode text as a v1.1 container.  Returns raw ciphertext."""
    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string.")
    _require_encryption_password(password)
    return encrypt_data(plaintext.encode("utf-8"), password)


def decrypt_text(encrypted: bytes, password: str) -> str:
    """Decrypt a v1.1 or legacy v1.0 container to Unicode text."""
    plaintext = decrypt_data(encrypted, password)
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TextDecodingError(
            "Decrypted data is not valid UTF-8 text. Use file decryption for binary data."
        ) from exc


def encrypt_file(
    input_path: PathLike,
    password: str,
    output_path: Optional[PathLike] = None,
    overwrite: bool = False,
) -> str:
    """Encrypt a file to a v1.1 container.  Returns the output path."""
    _require_encryption_password(password)
    return _encrypt_file(
        _expand(input_path),
        password,
        output_path=None if output_path is None else _expand(output_path),
        overwrite=overwrite,
    )


def decrypt_file(
    input_path: PathLike,
    password: str,
    output_path: Optional[PathLike] = None,
    overwrite: bool = False,
) -> str:
    """Decrypt a v1.1 or legacy v1.0 file.  Returns the output path."""
    return _decrypt_file(
        _expand(input_path),
        password,
        output_path=None if output_path is None else _expand(output_path),
        overwrite=overwrite,
    )


def default_encrypted_output_path(input_path: PathLike) -> str:
    return get_output_path(_expand(input_path), ".encrypted")


def default_decrypted_output_path(input_path: PathLike) -> str:
    return get_decrypted_output_path(_expand(input_path))


def save_bytes(path: PathLike, data: bytes, overwrite: bool = False) -> None:
    """Atomically write bytes without silently replacing an existing file."""
    write_file(_expand(path), data, overwrite=overwrite)


def parse_hex(value: str) -> bytes:
    """Decode hexadecimal ciphertext entered as text.

    Raises ``ValueError`` if the string is not valid hexadecimal.  Callers
    should treat that as invalid user input, not as a malformed container.
    """
    try:
        return bytes.fromhex(value.strip())
    except ValueError as exc:
        raise ValueError("Invalid hexadecimal data.") from exc


def _expand(path: PathLike) -> Path:
    return Path(path).expanduser()


__all__ = [
    "encrypt_text",
    "decrypt_text",
    "encrypt_file",
    "decrypt_file",
    "default_encrypted_output_path",
    "default_decrypted_output_path",
    "save_bytes",
    "parse_hex",
]
