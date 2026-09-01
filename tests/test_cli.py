import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

from application import encrypt_text
from cli import main
from crypto_core import encrypt_data
from exit_codes import (
    AUTH_ERROR,
    CANCELLED,
    FORMAT_ERROR,
    IO_ERROR,
    SUCCESS,
    USAGE_ERROR,
)
from file_format import MAGIC, parse_header
from version import __version__

ROOT = Path(__file__).resolve().parents[1]
LEGACY_VECTOR = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b"
    "bf09f0960e4034520923d43a56871875"
    "4f01cc43605c07f832a8d1bccdd2c8757376b98f1fd2831f7ea9e0e7d0b1a670"
)
SECRET = "cli-test-password-xyz"


@pytest.fixture(scope="module")
def hello_ciphertext():
    return encrypt_text("hello", SECRET)


def _patch_password(monkeypatch, password=SECRET, confirmation=None):
    prompts = []

    def fake_getpass(prompt=""):
        prompts.append(prompt)
        if "Confirm" in prompt:
            return password if confirmation is None else confirmation
        return password

    monkeypatch.setattr("password.getpass.getpass", fake_getpass)
    return prompts


def _run(monkeypatch, args, stdin="", password=SECRET, confirmation=None):
    prompts = _patch_password(monkeypatch, password=password, confirmation=confirmation)
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    code = main(args)
    return code, prompts


def test_version_constant_is_application_version():
    assert __version__ == "1.2.0"


def test_help_and_version(capsys):
    assert main(["--help"]) == SUCCESS
    help_text = capsys.readouterr().out
    assert "encrypt" in help_text
    assert "decrypt" in help_text
    assert "interactive" in help_text.lower()

    assert main(["--version"]) == SUCCESS
    version_text = capsys.readouterr().out
    assert "1.2.0" in version_text
    assert "LockByte" in version_text

    assert main(["-V"]) == SUCCESS
    assert "1.2.0" in capsys.readouterr().out


def test_command_specific_help(capsys):
    assert main(["encrypt", "--help"]) == SUCCESS
    encrypt_help = capsys.readouterr().out
    assert "text" in encrypt_help
    assert "file" in encrypt_help

    assert main(["encrypt", "file", "--help"]) == SUCCESS
    file_help = capsys.readouterr().out
    assert "INPUT" in file_help
    assert "--output" in file_help
    assert "--force" in file_help
    assert "overwrite" in file_help.lower()

    assert main(["decrypt", "text", "--help"]) == SUCCESS
    text_help = capsys.readouterr().out
    assert "hex" in text_help.lower()
    assert "password" in text_help.lower()

    assert main(["decrypt", "file", "--help"]) == SUCCESS
    decrypt_file_help = capsys.readouterr().out
    assert "INPUT" in decrypt_file_help
    assert "--force" in decrypt_file_help
    assert "authentication" in decrypt_file_help.lower()


def test_invalid_commands_and_options(capsys):
    assert main(["frobnicate"]) == USAGE_ERROR
    assert main(["encrypt"]) == USAGE_ERROR
    assert main(["encrypt", "file"]) == USAGE_ERROR
    assert main(["encrypt", "file", "--bogus"]) == USAGE_ERROR
    assert main(["--quiet", "--verbose", "encrypt", "text"]) == USAGE_ERROR
    capsys.readouterr()


def test_password_argument_is_rejected_without_leaking(capsys):
    secret = "leaked-secret-value"
    assert main(["encrypt", "text", "--password", secret]) == USAGE_ERROR
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err
    assert "command-line arguments" in captured.err


def test_no_args_starts_interactive(monkeypatch):
    monkeypatch.setattr("cli._run_interactive", lambda: 17)
    assert main([]) == 17


def test_encrypt_decrypt_text_round_trip(monkeypatch, capsys):
    code, prompts = _run(monkeypatch, ["encrypt", "text"], stdin="hello")
    assert code == SUCCESS
    assert any("Confirm" in prompt for prompt in prompts)
    captured = capsys.readouterr()
    hex_text = captured.out.strip()
    assert SECRET not in captured.out
    assert SECRET not in captured.err
    assert "Encryption successful." in captured.err

    code, prompts = _run(monkeypatch, ["decrypt", "text"], stdin=hex_text)
    assert code == SUCCESS
    assert not any("Confirm" in prompt for prompt in prompts)
    captured = capsys.readouterr()
    assert captured.out == "hello"
    assert SECRET not in captured.out
    assert SECRET not in captured.err


@pytest.mark.parametrize(
    "plaintext",
    [
        "",
        "English text",
        "فارسی",
        "العربية",
        "日本語",
        "🔐🌍✨",
        "Unicode — LockByte שלום مرحبا 日本語 🔒 " * 50,
    ],
)
def test_encrypt_decrypt_text_unicode_and_empty(monkeypatch, capsys, plaintext):
    code, _ = _run(monkeypatch, ["-q", "encrypt", "text"], stdin=plaintext)
    assert code == SUCCESS
    hex_text = capsys.readouterr().out.strip()
    code, _ = _run(monkeypatch, ["-q", "decrypt", "text"], stdin=hex_text)
    assert code == SUCCESS
    assert capsys.readouterr().out == plaintext


def test_text_decrypt_of_binary_payload_is_usage_error(monkeypatch, capsys):
    encrypted = encrypt_data(b"\xff\xfe\x00 binary", SECRET)
    code, _ = _run(monkeypatch, ["decrypt", "text"], stdin=encrypted.hex())
    assert code == USAGE_ERROR
    captured = capsys.readouterr()
    assert "UTF-8" in captured.err
    assert captured.out == ""


def test_text_wrong_password_and_invalid_hex(monkeypatch, capsys, hello_ciphertext):
    code, _ = _run(
        monkeypatch,
        ["decrypt", "text"],
        stdin=hello_ciphertext.hex(),
        password="wrong-password",
    )
    assert code == AUTH_ERROR
    captured = capsys.readouterr()
    assert "Authentication failed." in captured.err
    assert "wrong-password" not in captured.out
    assert "wrong-password" not in captured.err
    assert captured.out == ""

    code, _ = _run(monkeypatch, ["decrypt", "text"], stdin="not-hex")
    assert code == USAGE_ERROR
    assert "hexadecimal" in capsys.readouterr().err.lower()

    code, _ = _run(monkeypatch, ["decrypt", "text"], stdin="   ")
    assert code == USAGE_ERROR


def test_text_output_file_and_overwrite(monkeypatch, tmp_path, capsys):
    destination = tmp_path / "message.hex"
    code, _ = _run(
        monkeypatch,
        ["encrypt", "text", "-o", str(destination)],
        stdin="payload",
    )
    assert code == SUCCESS
    assert destination.is_file()
    hex_text = destination.read_text(encoding="utf-8")
    captured = capsys.readouterr()
    assert str(destination) in captured.out
    assert "payload" not in captured.err

    code, _ = _run(
        monkeypatch,
        ["encrypt", "text", "-o", str(destination)],
        stdin="other",
    )
    assert code == IO_ERROR
    assert destination.read_text(encoding="utf-8") == hex_text
    assert "already exists" in capsys.readouterr().err

    code, _ = _run(
        monkeypatch,
        ["encrypt", "text", "-o", str(destination), "--force"],
        stdin="other",
    )
    assert code == SUCCESS
    assert destination.read_text(encoding="utf-8") != hex_text


def test_new_text_encryption_is_v11_container(monkeypatch, capsys):
    code, _ = _run(monkeypatch, ["-q", "encrypt", "text"], stdin="container-check")
    assert code == SUCCESS
    encrypted = bytes.fromhex(capsys.readouterr().out.strip())
    assert encrypted.startswith(MAGIC)
    header = parse_header(encrypted[:64])
    assert header.version == 1
    assert header.algorithm_id == 1
    assert header.kdf_id == 1


def test_password_confirmation_mismatch_is_usage_error(monkeypatch, capsys):
    code, _ = _run(
        monkeypatch,
        ["encrypt", "text"],
        stdin="hello",
        password="one",
        confirmation="two",
    )
    assert code == USAGE_ERROR
    captured = capsys.readouterr()
    assert "do not match" in captured.err
    assert captured.out == ""


def test_non_utf8_stdin_is_usage_error(monkeypatch, capsys):
    _patch_password(monkeypatch)
    monkeypatch.setattr(
        sys, "stdin", io.TextIOWrapper(io.BytesIO(b"\xff\xfe"), encoding="utf-8")
    )
    assert main(["encrypt", "text"]) == USAGE_ERROR
    assert "UTF-8" in capsys.readouterr().err


def test_empty_encryption_password_is_usage_error(monkeypatch, capsys):
    code, _ = _run(monkeypatch, ["encrypt", "text"], stdin="hello", password="")
    assert code == USAGE_ERROR
    assert "cannot be empty" in capsys.readouterr().err


def test_password_eof_and_ctrl_c(monkeypatch, capsys):
    def eof(prompt=""):
        raise EOFError

    monkeypatch.setattr("password.getpass.getpass", eof)
    monkeypatch.setattr(sys, "stdin", io.StringIO("hello"))
    assert main(["encrypt", "text"]) == IO_ERROR
    assert "ended unexpectedly" in capsys.readouterr().err

    def cancelled(prompt=""):
        raise KeyboardInterrupt

    monkeypatch.setattr("password.getpass.getpass", cancelled)
    monkeypatch.setattr(sys, "stdin", io.StringIO("hello"))
    assert main(["encrypt", "text"]) == CANCELLED
    assert "cancelled" in capsys.readouterr().err.lower()


def test_file_encrypt_decrypt_custom_output(monkeypatch, tmp_path, capsys):
    source = tmp_path / "notes.txt"
    encrypted = tmp_path / "notes.lkb"
    restored = tmp_path / "notes.out"
    source.write_text("file secret", encoding="utf-8")

    code, _ = _run(
        monkeypatch,
        ["encrypt", "file", str(source), "-o", str(encrypted)],
    )
    assert code == SUCCESS
    captured = capsys.readouterr()
    assert str(encrypted) in captured.out
    assert "File encrypted successfully." in captured.err
    assert encrypted.read_bytes().startswith(MAGIC)

    code, _ = _run(
        monkeypatch,
        ["decrypt", "file", str(encrypted), "-o", str(restored)],
    )
    assert code == SUCCESS
    assert restored.read_text(encoding="utf-8") == "file secret"
    assert SECRET not in capsys.readouterr().out
    assert SECRET not in capsys.readouterr().err


def test_file_default_output_and_existing_destination(monkeypatch, tmp_path, capsys):
    source = tmp_path / "report.pdf"
    source.write_bytes(b"%PDF")
    code, _ = _run(monkeypatch, ["encrypt", "file", str(source)])
    assert code == SUCCESS
    default_output = tmp_path / "report.encrypted.pdf"
    assert default_output.is_file()
    original = default_output.read_bytes()
    capsys.readouterr()

    code, prompts = _run(monkeypatch, ["encrypt", "file", str(source)])
    assert code == IO_ERROR
    assert prompts == []
    assert default_output.read_bytes() == original
    err = capsys.readouterr().err
    assert "already exists" in err
    assert "--force" in err


def test_file_force_overwrite_and_same_path(monkeypatch, tmp_path, capsys):
    source = tmp_path / "data.bin"
    encrypted = tmp_path / "data.lkb"
    source.write_bytes(b"abcdef")
    _run(monkeypatch, ["encrypt", "file", str(source), "-o", str(encrypted)])
    first = encrypted.read_bytes()
    capsys.readouterr()

    code, _ = _run(
        monkeypatch,
        ["encrypt", "file", str(source), "-o", str(encrypted), "--force"],
    )
    assert code == SUCCESS
    assert encrypted.read_bytes() != first

    original = source.read_bytes()
    code, prompts = _run(
        monkeypatch,
        ["encrypt", "file", str(source), "-o", str(source), "--force"],
    )
    assert code == IO_ERROR
    assert prompts == []
    assert source.read_bytes() == original
    assert "must be different" in capsys.readouterr().err


def test_missing_file_does_not_prompt_for_password(monkeypatch, tmp_path, capsys):
    missing = tmp_path / "nope.bin"

    def boom(prompt=""):
        raise AssertionError("password should not be requested")

    monkeypatch.setattr("password.getpass.getpass", boom)
    assert main(["encrypt", "file", str(missing)]) == IO_ERROR
    assert "not found" in capsys.readouterr().err.lower()


def test_directory_input_is_io_error(monkeypatch, tmp_path, capsys):
    _patch_password(monkeypatch)
    assert main(["encrypt", "file", str(tmp_path)]) == IO_ERROR
    assert "regular file" in capsys.readouterr().err.lower()


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"%PDF-1.7\x00binary\xff",
        bytes(range(256)) * 8,
    ],
)
def test_file_cli_empty_and_binary(monkeypatch, tmp_path, content):
    source = tmp_path / "input.bin"
    encrypted = tmp_path / "input.lkb"
    restored = tmp_path / "input.out"
    source.write_bytes(content)
    assert _run(
        monkeypatch,
        ["-q", "encrypt", "file", str(source), "-o", str(encrypted)],
    )[0] == SUCCESS
    assert _run(
        monkeypatch,
        ["-q", "decrypt", "file", str(encrypted), "-o", str(restored)],
    )[0] == SUCCESS
    assert restored.read_bytes() == content


def test_large_file_cli_round_trip(monkeypatch, tmp_path):
    content = os.urandom(1024 * 256)
    source = tmp_path / "large.bin"
    encrypted = tmp_path / "large.lkb"
    restored = tmp_path / "large.out"
    source.write_bytes(content)
    assert _run(
        monkeypatch,
        ["-q", "encrypt", "file", str(source), "-o", str(encrypted)],
    )[0] == SUCCESS
    assert _run(
        monkeypatch,
        ["-q", "decrypt", "file", str(encrypted), "-o", str(restored)],
    )[0] == SUCCESS
    assert restored.read_bytes() == content


def test_force_does_not_bypass_authentication(monkeypatch, tmp_path):
    source = tmp_path / "secret.bin"
    encrypted = tmp_path / "secret.lkb"
    destination = tmp_path / "secret.out"
    source.write_bytes(b"do not replace the destination")
    assert _run(
        monkeypatch,
        ["-q", "encrypt", "file", str(source), "-o", str(encrypted)],
    )[0] == SUCCESS
    destination.write_bytes(b"original-destination")
    code, _ = _run(
        monkeypatch,
        ["decrypt", "file", str(encrypted), "-o", str(destination), "--force"],
        password="wrong-password",
    )
    assert code == AUTH_ERROR
    assert destination.read_bytes() == b"original-destination"
    assert not list(tmp_path.glob(f".{destination.name}.*.tmp"))


def test_failed_file_decryption_does_not_publish(monkeypatch, tmp_path, capsys):
    source = tmp_path / "secret.bin"
    encrypted = tmp_path / "secret.lkb"
    destination = tmp_path / "secret.out"
    source.write_bytes(b"do not publish this plaintext" * 50)
    assert _run(
        monkeypatch,
        ["-q", "encrypt", "file", str(source), "-o", str(encrypted)],
    )[0] == SUCCESS

    code, _ = _run(
        monkeypatch,
        ["decrypt", "file", str(encrypted), "-o", str(destination)],
        password="wrong-password",
    )
    assert code == AUTH_ERROR
    assert not destination.exists()
    assert not list(tmp_path.glob(f".{destination.name}.*.tmp"))
    captured = capsys.readouterr()
    assert "Authentication failed." in captured.err
    assert "wrong-password" not in captured.out
    assert "wrong-password" not in captured.err


def test_malformed_container_is_format_error_not_auth(monkeypatch, tmp_path, capsys):
    encrypted = tmp_path / "bad.lkb"
    encrypted.write_bytes(b"LKB!" + b"\x00" * 20)
    destination = tmp_path / "out.bin"
    code, _ = _run(
        monkeypatch,
        ["decrypt", "file", str(encrypted), "-o", str(destination)],
    )
    assert code == FORMAT_ERROR
    captured = capsys.readouterr()
    assert "Invalid or corrupted encrypted container." in captured.err
    assert "Authentication failed." not in captured.err
    assert not destination.exists()


def test_legacy_v10_text_decrypts_through_cli(monkeypatch, capsys):
    code, _ = _run(
        monkeypatch,
        ["-q", "decrypt", "text"],
        stdin=LEGACY_VECTOR.hex(),
        password="legacy-password",
    )
    assert code == SUCCESS
    assert capsys.readouterr().out == "legacy v1.0 fixture — سلام"


def test_legacy_v10_file_decrypts_through_cli(monkeypatch, tmp_path):
    encrypted = tmp_path / "legacy.encrypted"
    restored = tmp_path / "legacy.out"
    encrypted.write_bytes(LEGACY_VECTOR)
    code, _ = _run(
        monkeypatch,
        ["-q", "decrypt", "file", str(encrypted), "-o", str(restored)],
        password="legacy-password",
    )
    assert code == SUCCESS
    assert restored.read_bytes() == "legacy v1.0 fixture — سلام".encode("utf-8")


def test_quiet_and_verbose_file_output(monkeypatch, tmp_path, capsys):
    source = tmp_path / "doc.txt"
    encrypted = tmp_path / "doc.lkb"
    source.write_text("quiet-please", encoding="utf-8")

    code, _ = _run(
        monkeypatch,
        ["--quiet", "encrypt", "file", str(source), "-o", str(encrypted)],
    )
    assert code == SUCCESS
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""

    restored = tmp_path / "doc.out"
    code, _ = _run(
        monkeypatch,
        ["decrypt", "file", str(encrypted), "-o", str(restored), "--verbose"],
    )
    assert code == SUCCESS
    captured = capsys.readouterr()
    assert str(restored) in captured.out
    assert "Decrypting file:" in captured.err
    assert "Decrypted size:" in captured.err
    assert SECRET not in captured.out
    assert SECRET not in captured.err
    assert "quiet-please" not in captured.err


def test_quiet_preserves_errors(monkeypatch, tmp_path, capsys):
    source = tmp_path / "doc.txt"
    encrypted = tmp_path / "doc.lkb"
    source.write_text("data", encoding="utf-8")
    _run(monkeypatch, ["-q", "encrypt", "file", str(source), "-o", str(encrypted)])
    capsys.readouterr()
    code, _ = _run(
        monkeypatch,
        ["-q", "decrypt", "file", str(encrypted), "-o", str(tmp_path / "out")],
        password="nope",
    )
    assert code == AUTH_ERROR
    captured = capsys.readouterr()
    assert "Authentication failed." in captured.err
    assert captured.out == ""


def test_subprocess_help_and_version():
    env = os.environ.copy()
    version = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--version"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert version.returncode == SUCCESS
    assert "1.2.0" in version.stdout
    assert version.stderr == ""

    help_result = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--help"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert help_result.returncode == SUCCESS
    assert "encrypt" in help_result.stdout
    assert "decrypt" in help_result.stdout

    bad = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "encrypt", "file"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert bad.returncode == USAGE_ERROR
    assert bad.stdout == ""
    assert bad.stderr != ""


def test_interactive_text_encryption_uses_application_layer(monkeypatch, capsys):
    from cli_menu import handle_text_encryption

    answers = iter(["hello from menu", "n"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    _patch_password(monkeypatch, password="menu-password")
    handle_text_encryption()
    captured = capsys.readouterr()
    assert "Encryption successful" in captured.out
    assert "menu-password" not in captured.out
    assert "menu-password" not in captured.err
    hex_lines = [
        line.strip()
        for line in captured.out.splitlines()
        if line.strip() and all(c in "0123456789abcdef" for c in line.strip())
    ]
    assert hex_lines
    encrypted = bytes.fromhex(hex_lines[-1])
    assert encrypted.startswith(MAGIC)
