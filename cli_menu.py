import getpass
import sys
from pathlib import Path

from crypto_core import AuthenticationError, decrypt_data, encrypt_data
from errors import LockByteError
from file_handler import (
    decrypt_file,
    encrypt_file,
    get_decrypted_output_path,
    get_output_path,
    write_file,
)
from version import __version__


def print_banner():
    print("\n" + "=" * 50)
    print(f"     🔐 LockByte {__version__} — AES-256-GCM")
    print("=" * 50)
    print("  Authenticated encryption for text and files")
    print("  New files: Argon2id + AES-256-GCM")
    print("=" * 50 + "\n")


def get_password(prompt: str = "Enter password: ") -> str:
    return getpass.getpass(prompt)


def confirm_action(prompt: str) -> bool:
    response = input(f"{prompt} (y/n): ").lower().strip()
    return response == "y" or response == "yes"


def handle_text_encryption():
    print("\n📝 Text Encryption")
    print("-" * 30)

    # Empty text is valid ciphertext; the cryptographic API supports it too.
    plaintext = input("Enter text to encrypt: ")
    password = get_password("Enter encryption password: ")
    if not password:
        print("❌ Error: Password cannot be empty")
        return

    try:
        encrypted = encrypt_data(plaintext.encode("utf-8"), password)
        print("\n✅ Encryption successful!")
        print("-" * 30)
        print("Encrypted data (hex):")
        print(encrypted.hex())
        print("-" * 30)

        if confirm_action("\nSave encrypted data to file?"):
            filename = input("Filename (e.g., encrypted.bin): ").strip()
            if filename:
                write_file(filename, encrypted)
                print(f"✅ Saved to: {filename}")

    except (LockByteError, OSError, TypeError, ValueError) as exc:
        print(f"❌ Encryption failed: {exc}")


def handle_text_decryption():
    print("\n🔓 Text Decryption")
    print("-" * 30)

    hex_input = input("Enter encrypted data (hex): ").strip()
    if not hex_input:
        print("❌ Error: Encrypted data cannot be empty")
        return

    try:
        encrypted = bytes.fromhex(hex_input)
    except ValueError:
        print("❌ Error: Invalid hex string")
        return

    password = get_password("Enter decryption password: ")

    try:
        plaintext = decrypt_data(encrypted, password)
        print("\n✅ Decryption successful!")
        print("-" * 30)
        print("Decrypted text:")
        print(plaintext.decode("utf-8"))
        print("-" * 30)

    except AuthenticationError:
        print("❌ Decryption failed: authentication failed.")
        print("   The password may be incorrect or the encrypted data may have been modified.")
    except (LockByteError, UnicodeDecodeError, TypeError, ValueError) as exc:
        print(f"❌ Decryption failed: {exc}")


def handle_file_encryption():
    print("\n📁 File Encryption")
    print("-" * 30)

    file_path = input("Enter file path to encrypt: ").strip()
    if not file_path:
        print("❌ Error: File path cannot be empty")
        return
    source = Path(file_path)
    if not source.exists():
        print(f"❌ File not found: {file_path}")
        return

    password = get_password("Enter encryption password: ")
    if not password:
        print("❌ Error: Password cannot be empty")
        return

    output_path = get_output_path(file_path, ".encrypted")
    custom = input(f"Output path [{output_path}]: ").strip()
    if custom:
        output_path = custom

    try:
        encrypt_file(file_path, password, output_path=output_path)
        original_size = source.stat().st_size
        encrypted_size = Path(output_path).stat().st_size
        print("\n✅ File encrypted successfully!")
        print(f"   Output: {output_path}")
        print(f"   Original size: {original_size} bytes")
        print(f"   Encrypted size: {encrypted_size} bytes")

    except (LockByteError, OSError, TypeError, ValueError) as exc:
        print(f"❌ Encryption failed: {exc}")


def handle_file_decryption():
    print("\n📁 File Decryption")
    print("-" * 30)

    file_path = input("Enter encrypted file path: ").strip()
    if not file_path:
        print("❌ Error: File path cannot be empty")
        return
    source = Path(file_path)
    if not source.exists():
        print(f"❌ File not found: {file_path}")
        return

    password = get_password("Enter decryption password: ")
    output_path = get_decrypted_output_path(file_path)
    custom = input(f"Output path [{output_path}]: ").strip()
    if custom:
        output_path = custom

    try:
        decrypt_file(file_path, password, output_path=output_path)
        decrypted_size = Path(output_path).stat().st_size
        print("\n✅ File decrypted successfully!")
        print(f"   Output: {output_path}")
        print(f"   Decrypted size: {decrypted_size} bytes")

    except AuthenticationError:
        print("❌ Decryption failed: authentication failed.")
        print("   The password may be incorrect or the encrypted file may have been modified.")
    except (LockByteError, OSError, TypeError, ValueError) as exc:
        print(f"❌ Decryption failed: {exc}")


def main_menu():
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

        choice = input("Select option (1-5): ").strip()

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
            sys.exit(0)
        else:
            print("❌ Invalid option. Please choose 1-5")

        input("\nPress Enter to continue...")


def run():
    print_banner()
    main_menu()
