import pytest

from application import decrypt_text, encrypt_text, parse_hex
from errors import PasswordError, TextDecodingError
from file_format import MAGIC, parse_header


def test_encrypt_text_rejects_empty_password():
    with pytest.raises(PasswordError, match="cannot be empty"):
        encrypt_text("hello", "")


def test_encrypt_text_produces_v11_container():
    encrypted = encrypt_text("hello", "password")
    assert encrypted.startswith(MAGIC)
    header = parse_header(encrypted[:64])
    assert header.version == 1
    assert header.kdf_id == 1
    assert decrypt_text(encrypted, "password") == "hello"


def test_encrypt_text_supports_empty_and_unicode():
    password = "unicode-password"
    assert decrypt_text(encrypt_text("", password), password) == ""
    text = "فارسی العربية 日本語 🔐"
    assert decrypt_text(encrypt_text(text, password), password) == text


def test_decrypt_text_rejects_non_utf8_payload():
    from crypto_core import encrypt_data

    encrypted = encrypt_data(b"\xff\xfe", "password")
    with pytest.raises(TextDecodingError):
        decrypt_text(encrypted, "password")


def test_parse_hex_accepts_whitespace_and_rejects_garbage():
    assert parse_hex("00 ff\nAA") == b"\x00\xff\xaa"
    with pytest.raises(ValueError, match="Invalid hexadecimal"):
        parse_hex("zz")
