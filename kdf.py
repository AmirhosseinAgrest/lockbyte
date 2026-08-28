"""Password-based key derivation used by LockByte.

The legacy PBKDF2 function is intentionally kept separate from the Argon2id
implementation.  This prevents a new-file change from changing the meaning
of existing v1.0 ciphertext.
"""

from dataclasses import dataclass
import hashlib

from argon2 import Type
from argon2.exceptions import HashingError
from argon2.low_level import hash_secret_raw

from errors import KDFError

PASSWORD_ENCODING = "utf-8"
KEY_LENGTH = 32
LEGACY_PBKDF2_ITERATIONS = 100_000
LEGACY_SALT_LENGTH = 16

ARGON2ID_KDF_ID = 1
ARGON2_SALT_LENGTH = 16
ARGON2_MIN_MEMORY_KIB = 8 * 1024
# Header values are attacker-controlled until GCM authentication succeeds.
# Keep the accepted upper envelope at the normal local-tool profile so a
# malformed file cannot amplify the work beyond an ordinary decryption.
ARGON2_MAX_MEMORY_KIB = 64 * 1024
ARGON2_MIN_TIME_COST = 1
ARGON2_MAX_TIME_COST = 3
ARGON2_MIN_PARALLELISM = 1
ARGON2_MAX_PARALLELISM = 1


@dataclass(frozen=True)
class Argon2Parameters:
    """Argon2id parameters serialized in every v1.1 container.

    The default is deliberately a local-tool profile: 64 MiB of memory, three
    passes, and one lane.  It is materially more resistant to offline password
    guessing than the v1.0 PBKDF2 profile while remaining usable on ordinary
    desktop systems.  The format carries these values so future profiles can
    be introduced without making files depend on application defaults.
    """

    memory_cost_kib: int = 64 * 1024
    time_cost: int = 3
    parallelism: int = 1

    def validate(self) -> None:
        """Reject parameters outside the resource and security policy."""
        if not isinstance(self.memory_cost_kib, int):
            raise ValueError("Argon2 memory cost must be an integer.")
        if not isinstance(self.time_cost, int):
            raise ValueError("Argon2 time cost must be an integer.")
        if not isinstance(self.parallelism, int):
            raise ValueError("Argon2 parallelism must be an integer.")
        if not ARGON2_MIN_MEMORY_KIB <= self.memory_cost_kib <= ARGON2_MAX_MEMORY_KIB:
            raise ValueError("Argon2 memory cost is outside the supported range.")
        if not ARGON2_MIN_TIME_COST <= self.time_cost <= ARGON2_MAX_TIME_COST:
            raise ValueError("Argon2 time cost is outside the supported range.")
        if not ARGON2_MIN_PARALLELISM <= self.parallelism <= ARGON2_MAX_PARALLELISM:
            raise ValueError("Argon2 parallelism is outside the supported range.")
        # This is also required by Argon2's own API, and makes the constraint
        # explicit before an attacker-controlled header can reach the KDF.
        if self.memory_cost_kib < 8 * self.parallelism:
            raise ValueError("Argon2 memory cost is too small for its parallelism.")


DEFAULT_ARGON2ID_PARAMETERS = Argon2Parameters()


def _password_bytes(password: str) -> bytes:
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    return password.encode(PASSWORD_ENCODING)


def derive_legacy_key(password: str, salt: bytes) -> bytes:
    """Derive the exact v1.0 AES key using PBKDF2-HMAC-SHA256.

    Do not change this function: its parameters are part of the legacy file
    format and are required to decrypt files created by LockByte v1.0.0.
    """
    # The legacy file reader always supplies its 16-byte field.  The helper
    # intentionally leaves arbitrary salt handling unchanged for callers that
    # used the original v1.0 function directly.
    return hashlib.pbkdf2_hmac(
        "sha256",
        _password_bytes(password),
        salt,
        LEGACY_PBKDF2_ITERATIONS,
        dklen=KEY_LENGTH,
    )


def derive_argon2id_key(
    password: str,
    salt: bytes,
    parameters: Argon2Parameters = DEFAULT_ARGON2ID_PARAMETERS,
) -> bytes:
    """Derive a 256-bit AES key with Argon2id.

    Argon2 itself is provided by argon2-cffi; LockByte does not implement a
    password hashing primitive.  Validation is performed before calling the
    library so untrusted file headers cannot request unbounded resources.
    """
    if len(salt) != ARGON2_SALT_LENGTH:
        raise ValueError("Argon2 salt has an invalid length.")
    parameters.validate()
    try:
        return hash_secret_raw(
            secret=_password_bytes(password),
            salt=salt,
            time_cost=parameters.time_cost,
            memory_cost=parameters.memory_cost_kib,
            parallelism=parameters.parallelism,
            hash_len=KEY_LENGTH,
            type=Type.ID,
        )
    except HashingError as exc:
        raise KDFError("Password key derivation failed.") from exc


def derive_key_for_kdf(
    password: str,
    salt: bytes,
    kdf_identifier: int,
    parameters: Argon2Parameters,
) -> bytes:
    """Dispatch a modern KDF without coupling it to AES-GCM code."""
    if kdf_identifier == ARGON2ID_KDF_ID:
        return derive_argon2id_key(password, salt, parameters)
    raise ValueError("Unsupported key derivation function.")
