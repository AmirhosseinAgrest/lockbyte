"""Interactive menu for LockByte.

This module provides the original menu-driven workflow.  Encryption and
decryption are performed through the application layer, not here.
"""

from __future__ import annotations

import sys
from pathlib import Path

from application import (
    default_decrypted_output_path,
    default_encrypted_output_path,
    decrypt_file,
    decrypt_text,
    encrypt_file,
    encrypt_text,
    parse_hex,
    save_bytes,
)
from errors import AuthenticationError, LockByteError, PasswordError
from exit_codes import CANCELLED, SUCCESS
from password import read_password
from version import __version__


def print_banner() -> None:
    print("\n" + "=" * 50)
    print(f"     🔐 LockByte {__version__} — AES-256-GCM")
    print("=" * 50)
    print("  Authenticated encryption for text and files")
    print("  New files: Argon2id + AES-256-GCM")
    print("=" * 50 + "\n")


def confirm_action(prompt: str) -> bool:
    try:
        response = input(f"{prompt} (y/n): ").lower().strip()
    except EOFError:
        return False
    return response in {"y", "yes"}


def handle_text_encryption() -> None:
    print("\n📝 Text Encryption")
    print("-" * 30)

    # Empty text is valid ciphertext; the cryptographic API supports it too.
    try:
        plaintext = input("Enter text to encrypt: ")
    except EOFError:
        print("❌ Error: Input ended unexpectedly.")
        return

    try:
        password = read_password(
            "Enter encryption password: ",
            confirm=True,
            confirm_prompt="Confirm encryption password: ",
            allow_empty=False,
        )
        encrypted = encrypt_text(plaintext, password)
        print("\n✅ Encryption successful!")
        print("-" * 30)
        print("Encrypted data (hex):")
        print(encrypted.hex())
        print("-" * 30)

        if confirm_action("\nSave encrypted data to file?"):
            filename = input("Filename (e.g., encrypted.bin): ").strip()
            if filename:
                save_bytes(filename, encrypted)
                print(f"✅ Saved to: {filename}")

    except PasswordError as exc:
        print(f"❌ Error: {exc}")
    except (LockByteError, OSError, TypeError, ValueError) as exc:
        print(f"❌ Encryption failed: {exc}")


def handle_text_decryption() -> None:
    print("\n🔓 Text Decryption")
    print("-" * 30)

    try:
        hex_input = input("Enter encrypted data (hex): ").strip()
    except EOFError:
        print("❌ Error: Input ended unexpectedly.")
        return
    if not hex_input:
        print("❌ Error: Encrypted data cannot be empty")
        return

    try:
        encrypted = parse_hex(hex_input)
    except ValueError:
        print("❌ Error: Invalid hex string")
        return

    try:
        password = read_password(
            "Enter decryption password: ",
            confirm=False,
            allow_empty=True,
        )
        plaintext = decrypt_text(encrypted, password)
        print("\n✅ Decryption successful!")
        print("-" * 30)
        print("Decrypted text:")
        print(plaintext)
        print("-" * 30)

    except AuthenticationError:
        print("❌ Decryption failed: authentication failed.")
        print("   The password may be incorrect or the encrypted data may have been modified.")
    except PasswordError as exc:
        print(f"❌ Error: {exc}")
    except (LockByteError, UnicodeDecodeError, TypeError, ValueError) as exc:
        print(f"❌ Decryption failed: {exc}")


def handle_file_encryption() -> None:
    print("\n📁 File Encryption")
    print("-" * 30)

    try:
        file_path = input("Enter file path to encrypt: ").strip()
    except EOFError:
        print("❌ Error: Input ended unexpectedly.")
        return
    if not file_path:
        print("❌ Error: File path cannot be empty")
        return
    source = Path(file_path).expanduser()
    if not source.exists():
        print(f"❌ File not found: {file_path}")
        return

    try:
        output_path = default_encrypted_output_path(source)
        custom = input(f"Output path [{output_path}]: ").strip()
        if custom:
            output_path = custom
        overwrite = False
        destination = Path(output_path).expanduser()
        if destination.exists():
            if not confirm_action("Output file already exists. Overwrite?"):
                print("Cancelled.")
                return
            overwrite = True

        password = read_password(
            "Enter encryption password: ",
            confirm=True,
            confirm_prompt="Confirm encryption password: ",
            allow_empty=False,
        )
        result = encrypt_file(
            source, password, output_path=output_path, overwrite=overwrite
        )
        original_size = source.stat().st_size
        encrypted_size = Path(result).stat().st_size
        print("\n✅ File encrypted successfully!")
        print(f"   Output: {result}")
        print(f"   Original size: {original_size} bytes")
        print(f"   Encrypted size: {encrypted_size} bytes")

    except PasswordError as exc:
        print(f"❌ Error: {exc}")
    except (LockByteError, OSError, TypeError, ValueError) as exc:
        print(f"❌ Encryption failed: {exc}")


def handle_file_decryption() -> None:
    print("\n📁 File Decryption")
    print("-" * 30)

    try:
        file_path = input("Enter encrypted file path: ").strip()
    except EOFError:
        print("❌ Error: Input ended unexpectedly.")
        return
    if not file_path:
        print("❌ Error: File path cannot be empty")
        return
    source = Path(file_path).expanduser()
    if not source.exists():
        print(f"❌ File not found: {file_path}")
        return

    try:
        output_path = default_decrypted_output_path(source)
        custom = input(f"Output path [{output_path}]: ").strip()
        if custom:
            output_path = custom
        overwrite = False
        destination = Path(output_path).expanduser()
        if destination.exists():
            if not confirm_action("Output file already exists. Overwrite?"):
                print("Cancelled.")
                return
            overwrite = True

        password = read_password(
            "Enter decryption password: ",
            confirm=False,
            allow_empty=True,
        )
        result = decrypt_file(
            source, password, output_path=output_path, overwrite=overwrite
        )
        decrypted_size = Path(result).stat().st_size
        print("\n✅ File decrypted successfully!")
        print(f"   Output: {result}")
        print(f"   Decrypted size: {decrypted_size} bytes")

    except AuthenticationError:
        print("❌ Decryption failed: authentication failed.")
        print("   The password may be incorrect or the encrypted file may have been modified.")
    except PasswordError as exc:
        print(f"❌ Error: {exc}")
    except (LockByteError, OSError, TypeError, ValueError) as exc:
        print(f"❌ Decryption failed: {exc}")


def main_menu() -> int:
    while True:
        print("\n" + "=" * 40)
        print("📋 MAIN MENU")
        print("=" * 40)
        print("1. Encrypt text")
        print("2. Decrypt text")
        print("3. Encrypt file")
        print("4. Decrypt file")
        print("5. Exit")
        print("-" * 40)

        try:
            choice = input("Select option (1-5): ").strip()
        except EOFError:
            print("\n👋 Goodbye!")
            return SUCCESS

        if choice == "1":
            handle_text_encryption()
        elif choice == "2":
            handle_text_decryption()
        elif choice == "3":
            handle_file_encryption()
        elif choice == "4":
            handle_file_decryption()
        elif choice == "5":
            print("\n👋 Goodbye!")
            return SUCCESS
        else:
            print("❌ Invalid option. Please choose 1-5")

        try:
            input("\nPress Enter to continue...")
        except EOFError:
            print("\n👋 Goodbye!")
            return SUCCESS


def run() -> int:
    try:
        print_banner()
        return main_menu()
    except KeyboardInterrupt:
        print("\n👋 Goodbye!")
        return CANCELLED
