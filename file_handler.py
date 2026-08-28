"""Safe, streaming file operations for LockByte."""

import os
import tempfile
from pathlib import Path
from typing import BinaryIO, Optional, Tuple, Union

from crypto_core import DEFAULT_CHUNK_SIZE, decrypt_stream, encrypt_stream

PathLike = Union[str, os.PathLike]


def read_file(file_path: PathLike) -> bytes:
    """Read a small file for compatibility with the original helper API.

    Encryption/decryption of files does not use this convenience function; it
    streams through ``encrypt_file`` and ``decrypt_file`` instead.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")
    with path.open("rb") as file_obj:
        return file_obj.read()


def _atomic_write_bytes(path: Path, data: bytes, overwrite: bool) -> None:
    if path.exists() and not overwrite:
        raise FileExistsError(f"Output file already exists: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Optional[Path] = None
    try:
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
        )
        temporary_path = Path(temporary_name)
        os.chmod(temporary_name, 0o600)
        with os.fdopen(fd, "wb") as file_obj:
            file_obj.write(data)
        _finalize_temporary(temporary_path, path, overwrite)
        temporary_path = None
    finally:
        if temporary_path is not None:
            _remove_temporary(temporary_path)


def write_file(
    file_path: PathLike,
    data: bytes,
    overwrite: bool = False,
) -> None:
    """Write bytes atomically without silently replacing an existing file."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("File data must be bytes.")
    _atomic_write_bytes(Path(file_path), bytes(data), overwrite)


def get_output_path(input_path: PathLike, suffix: str) -> str:
    """Preserve LockByte v1.0's default ``stem + suffix + extension`` name."""
    path = Path(input_path)
    return str(path.parent / f"{path.stem}{suffix}{path.suffix}")


def get_decrypted_output_path(input_path: PathLike) -> str:
    """Return the historical default plaintext name for an encrypted path."""
    path = Path(input_path)
    marker = ".encrypted"
    if marker in path.name:
        name = path.name.replace(marker, "", 1)
        return str(path.parent / name)
    return get_output_path(path, ".decrypted")


def _resolved(path: Path) -> Path:
    return path.expanduser().resolve(strict=False)


def _ensure_distinct(source: Path, destination: Path) -> None:
    if _resolved(source) == _resolved(destination):
        raise ValueError("Input and output paths must be different.")


def _create_temporary(path: Path) -> Tuple[Path, BinaryIO]:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    temporary_path = Path(temporary_name)
    try:
        os.chmod(temporary_name, 0o600)
        # Keep the descriptor returned by mkstemp open.  Closing and reopening
        # by pathname would introduce a needless symlink/replacement race.
        return temporary_path, os.fdopen(fd, "w+b")
    except (OSError, ValueError):
        try:
            os.close(fd)
        except OSError:
            pass
        _remove_temporary(temporary_path)
        raise


def _remove_temporary(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _finalize_temporary(temporary: Path, destination: Path, overwrite: bool) -> None:
    """Publish a completed temporary file atomically.

    A hard link is used for the no-overwrite path.  Unlike a check followed by
    ``rename``, it fails atomically if another process creates the destination
    between the check and publication.
    """
    if overwrite:
        os.replace(str(temporary), str(destination))
        return
    try:
        os.link(str(temporary), str(destination))
    finally:
        _remove_temporary(temporary)


def encrypt_file(
    input_path: PathLike,
    password: str,
    output_path: Optional[PathLike] = None,
    overwrite: bool = False,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Encrypt a file to a v1.1 container without whole-file buffering."""
    source = Path(input_path)
    if not source.exists():
        raise FileNotFoundError(f"File not found: {input_path}")
    if not source.is_file():
        raise ValueError("Input path is not a regular file.")
    destination = Path(output_path) if output_path is not None else Path(
        get_output_path(source, ".encrypted")
    )
    _ensure_distinct(source, destination)
    if destination.exists() and not overwrite:
        raise FileExistsError(f"Output file already exists: {destination}")

    temporary, destination_file = _create_temporary(destination)
    try:
        with destination_file:
            with source.open("rb") as source_file:
                source_stat = os.fstat(source_file.fileno())
                source_size = source_stat.st_size
                encrypt_stream(
                    source_file,
                    destination_file,
                    password,
                    source_size,
                    chunk_size=chunk_size,
                )
                destination_file.flush()
                os.fsync(destination_file.fileno())
                # A concurrent truncate/append must not produce a container
                # whose authenticated length claims something different from
                # the input.
                if os.fstat(source_file.fileno()).st_size != source_size:
                    raise OSError("Input file changed while it was being encrypted.")
        _finalize_temporary(temporary, destination, overwrite)
    finally:
        _remove_temporary(temporary)
    return str(destination)


def decrypt_file(
    input_path: PathLike,
    password: str,
    output_path: Optional[PathLike] = None,
    overwrite: bool = False,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Decrypt a v1.1 or legacy v1.0 file safely and streamingly.

    Plaintext is written only to a private temporary file.  It is published
    after the complete GCM authentication tag verifies; all failure paths
    remove that temporary file.
    """
    source = Path(input_path)
    if not source.exists():
        raise FileNotFoundError(f"File not found: {input_path}")
    if not source.is_file():
        raise ValueError("Input path is not a regular file.")
    destination = Path(output_path) if output_path is not None else Path(
        get_decrypted_output_path(source)
    )
    _ensure_distinct(source, destination)
    if destination.exists() and not overwrite:
        raise FileExistsError(f"Output file already exists: {destination}")

    temporary, destination_file = _create_temporary(destination)
    try:
        with destination_file:
            with source.open("rb") as source_file:
                encrypted_size = os.fstat(source_file.fileno()).st_size
                decrypt_stream(
                    source_file,
                    destination_file,
                    password,
                    encrypted_size=encrypted_size,
                    chunk_size=chunk_size,
                )
                destination_file.flush()
                os.fsync(destination_file.fileno())
            _finalize_temporary(temporary, destination, overwrite)
    finally:
        _remove_temporary(temporary)
    return str(destination)
