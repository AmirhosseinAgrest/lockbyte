"""Exceptions shared by LockByte's cryptographic and file-format layers."""


class LockByteError(Exception):
    """Base class for expected, user-facing LockByte failures."""


class FormatError(LockByteError):
    """The input is not a valid or supported LockByte container."""


class AuthenticationError(LockByteError):
    """Authenticated decryption failed."""


class KDFError(LockByteError):
    """A configured password-based key derivation operation failed."""
