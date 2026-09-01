from application import encrypt_text
from cli_menu import handle_text_decryption, run
from exit_codes import SUCCESS


def test_interactive_exit(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "5")
    assert run() == SUCCESS
    captured = capsys.readouterr()
    assert "LockByte 1.2.0" in captured.out
    assert "Goodbye" in captured.out


def test_interactive_text_decrypt_wrong_password(monkeypatch, capsys):
    encrypted = encrypt_text("secret", "right-password")
    answers = iter([encrypted.hex()])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr("password.getpass.getpass", lambda prompt="": "wrong-password")
    handle_text_decryption()
    captured = capsys.readouterr()
    assert "authentication failed" in captured.out.lower()
    assert "wrong-password" not in captured.out
    assert "secret" not in captured.out
    assert captured.err == ""


def test_interactive_text_decrypt_success(monkeypatch, capsys):
    encrypted = encrypt_text("secret-text", "right-password")
    answers = iter([encrypted.hex()])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr("password.getpass.getpass", lambda prompt="": "right-password")
    handle_text_decryption()
    captured = capsys.readouterr()
    assert "Decryption successful" in captured.out
    assert "secret-text" in captured.out
    assert "right-password" not in captured.out
