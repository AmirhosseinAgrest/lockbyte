"""Exceptions shared by LockByte's cryptographic and file-format layers."""


class LockByteError(Exception):
    """Base class for expected, user-facing LockByte failures."""


class FormatError(LockByteError):
    """The input is not a valid or supported LockByte container."""


class AuthenticationError(LockByteError):
    """Authenticated decryption failed."""


class KDFError(LockByteError):
    """A configured password-based key derivation operation failed."""


class PasswordError(LockByteError):
    """The password was empty, did not match confirmation, or was rejected."""


class PasswordInputError(PasswordError):
    """The password could not be read from a hidden prompt."""


class UserInputError(LockByteError):
    """User-provided input is invalid before cryptographic processing."""


class TextDecodingError(LockByteError):
    """Decrypted bytes are not valid UTF-8 text."""


class PathError(LockByteError):
    """A filesystem path cannot be used for the requested operation."""
