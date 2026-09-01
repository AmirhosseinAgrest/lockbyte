import getpass

import pytest

from errors import PasswordError, PasswordInputError
from password import read_password


def test_read_password_returns_hidden_input(monkeypatch):
    prompts = []

    def fake_getpass(prompt=""):
        prompts.append(prompt)
        return "hidden-secret"

    monkeypatch.setattr("password.getpass.getpass", fake_getpass)
    assert read_password(allow_empty=False) == "hidden-secret"
    assert prompts == ["Enter password: "]


def test_encryption_password_is_confirmed(monkeypatch):
    prompts = []

    def fake_getpass(prompt=""):
        prompts.append(prompt)
        return "same-password"

    monkeypatch.setattr("password.getpass.getpass", fake_getpass)
    assert read_password(confirm=True, allow_empty=False) == "same-password"
    assert prompts == ["Enter password: ", "Confirm password: "]


def test_password_confirmation_mismatch(monkeypatch):
    def fake_getpass(prompt=""):
        if "Confirm" in prompt:
            return "other"
        return "first"

    monkeypatch.setattr("password.getpass.getpass", fake_getpass)
    with pytest.raises(PasswordError, match="do not match"):
        read_password(confirm=True, allow_empty=False)


def test_empty_password_rejected_for_encryption(monkeypatch):
    monkeypatch.setattr("password.getpass.getpass", lambda prompt="": "")
    with pytest.raises(PasswordError, match="cannot be empty"):
        read_password(confirm=True, allow_empty=False)


def test_empty_password_allowed_for_decryption(monkeypatch):
    monkeypatch.setattr("password.getpass.getpass", lambda prompt="": "")
    assert read_password(confirm=False, allow_empty=True) == ""


def test_eof_becomes_password_input_error(monkeypatch):
    def fake_getpass(prompt=""):
        raise EOFError

    monkeypatch.setattr("password.getpass.getpass", fake_getpass)
    with pytest.raises(PasswordInputError, match="ended unexpectedly"):
        read_password()


def test_echo_fallback_is_refused(monkeypatch):
    def fake_getpass(prompt=""):
        raise getpass.GetPassWarning("Can not control echo on the terminal.")

    monkeypatch.setattr("password.getpass.getpass", fake_getpass)
    with pytest.raises(PasswordInputError, match="hidden input is unavailable"):
        read_password()


def test_password_is_not_included_in_exceptions(monkeypatch):
    secret = "super-secret-value-xyz"

    def fake_getpass(prompt=""):
        if "Confirm" in prompt:
            return "different"
        return secret

    monkeypatch.setattr("password.getpass.getpass", fake_getpass)
    with pytest.raises(PasswordError) as raised:
        read_password(confirm=True, allow_empty=False)
    assert secret not in str(raised.value)
    assert secret not in repr(raised.value)
