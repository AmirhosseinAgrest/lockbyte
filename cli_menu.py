import getpass
import sys
from typing import Callable

from crypto_core import encrypt_data, decrypt_data
from file_handler import read_file, write_file, get_output_path


def print_banner():
    print("\n" + "=" * 50)
    print("     🔐 AES-256-GCM Encryption Tool")
    print("=" * 50)
    print("  Secure encryption for text and files")
    print("  Mode: AES-256-GCM (Authenticated)")
    print("=" * 50 + "\n")


def get_password(prompt: str = "Enter password: ") -> str:
    return getpass.getpass(prompt)


def confirm_action(prompt: str) -> bool:
    response = input(f"{prompt} (y/n): ").lower().strip()
    return response == 'y' or response == 'yes'


def handle_text_encryption():
    print("\n📝 Text Encryption")
    print("-" * 30)
    
    plaintext = input("Enter text to encrypt: ")
    if not plaintext:
        print("❌ Error: Text cannot be empty")
        return
    
    password = get_password("Enter encryption password: ")
    if not password:
        print("❌ Error: Password cannot be empty")
        return
    
    try:
        encrypted = encrypt_data(plaintext.encode('utf-8'), password)
        print("\n✅ Encryption successful!")
        print("-" * 30)
        print("Encrypted data (hex):")
        print(encrypted.hex())
        print("-" * 30)
        
        if confirm_action("\nSave encrypted data to file?"):
            filename = input("Filename (e.g., encrypted.txt): ").strip()
            if filename:
                write_file(filename, encrypted)
                print(f"✅ Saved to: {filename}")
    
    except Exception as e:
        print(f"❌ Encryption failed: {e}")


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
        print(plaintext.decode('utf-8'))
        print("-" * 30)
    
    except Exception as e:
        print(f"❌ Decryption failed: {e}")
        print("   (Wrong password or corrupted data)")


def handle_file_encryption():
    print("\n📁 File Encryption")
    print("-" * 30)
    
    file_path = input("Enter file path to encrypt: ").strip()
    if not file_path:
        print("❌ Error: File path cannot be empty")
        return
    
    try:
        data = read_file(file_path)
    except FileNotFoundError as e:
        print(f"❌ {e}")
        return
    except Exception as e:
        print(f"❌ Error reading file: {e}")
        return
    
    password = get_password("Enter encryption password: ")
    if not password:
        print("❌ Error: Password cannot be empty")
        return
    
    try:
        encrypted = encrypt_data(data, password)
        
        output_path = get_output_path(file_path, ".encrypted")
        custom = input(f"Output path [{output_path}]: ").strip()
        if custom:
            output_path = custom
        
        write_file(output_path, encrypted)
        print(f"\n✅ File encrypted successfully!")
        print(f"   Output: {output_path}")
        print(f"   Original size: {len(data)} bytes")
        print(f"   Encrypted size: {len(encrypted)} bytes")
    
    except Exception as e:
        print(f"❌ Encryption failed: {e}")


def handle_file_decryption():
    print("\n📁 File Decryption")
    print("-" * 30)
    
    file_path = input("Enter encrypted file path: ").strip()
    if not file_path:
        print("❌ Error: File path cannot be empty")
        return
    
    try:
        encrypted = read_file(file_path)
    except FileNotFoundError as e:
        print(f"❌ {e}")
        return
    except Exception as e:
        print(f"❌ Error reading file: {e}")
        return
    
    password = get_password("Enter decryption password: ")
    
    try:
        plaintext = decrypt_data(encrypted, password)
        
        output_path = file_path.replace(".encrypted", "")
        if output_path == file_path:
            output_path = get_output_path(file_path, ".decrypted")
        
        custom = input(f"Output path [{output_path}]: ").strip()
        if custom:
            output_path = custom
        
        write_file(output_path, plaintext)
        print(f"\n✅ File decrypted successfully!")
        print(f"   Output: {output_path}")
        print(f"   Decrypted size: {len(plaintext)} bytes")
    
    except Exception as e:
        print(f"❌ Decryption failed: {e}")
        print("   (Wrong password or corrupted file)")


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
        
        if choice == '1':
            handle_text_encryption()
        elif choice == '2':
            handle_text_decryption()
        elif choice == '3':
            handle_file_encryption()
        elif choice == '4':
            handle_file_decryption()
        elif choice == '5':
            print("\n👋 Goodbye!")
            sys.exit(0)
        else:
            print("❌ Invalid option. Please choose 1-5")
        
        input("\nPress Enter to continue...")


def run():
    print_banner()
    main_menu()