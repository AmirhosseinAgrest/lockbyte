"""Secure password acquisition for LockByte.

Passwords are read through a hidden prompt.  They are never taken from
command-line arguments, never written to stdout or stderr, and never placed
in exception messages.  If the terminal cannot disable echo, the operation
fails instead of falling back to a visible prompt.
"""

from __future__ import annotations

import getpass
import warnings

from errors import PasswordError, PasswordInputError


def read_password(
    prompt: str = "Enter password: ",
    *,
    confirm: bool = False,
    confirm_prompt: str = "Confirm password: ",
    allow_empty: bool = False,
) -> str:
    """Read a password from a hidden terminal prompt.

    ``confirm`` should be true for encryption so a mistyped new password is
    caught before data is protected with it.  Decryption should not confirm.

    ``allow_empty`` is false for encryption.  Decryption may pass an empty
    password through to the cryptographic layer, which will fail
    authentication unless the ciphertext was actually created with one.
    """
    password = _prompt_hidden(prompt)
    if confirm:
        confirmation = _prompt_hidden(confirm_prompt)
        if password != confirmation:
            raise PasswordError("Passwords do not match.")
    if not allow_empty and password == "":
        raise PasswordError("Password cannot be empty.")
    return password


def _prompt_hidden(prompt: str) -> str:
    """Read a password without echo, refusing an echoing fallback."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning as exc:
            raise PasswordInputError(
                "Cannot read password securely because hidden input is unavailable."
            ) from exc
        except EOFError as exc:
            raise PasswordInputError(
                "Password input ended unexpectedly."
            ) from exc
