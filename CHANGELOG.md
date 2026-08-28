# Changelog

All notable changes to LockByte are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-08-28

### Security
- Added Argon2id password-based key derivation for new encrypted data.
- Authenticated the complete v1.1 serialized header as AES-GCM associated data.
- Added bounded validation for attacker-controlled Argon2 parameters before processing.
- Added explicit format, authentication, and KDF error handling.

### Added
- Versioned, self-describing v1.1 binary container format with magic identifier.
- Streaming file encryption and decryption (no memory limits for large files).
- Temporary-file decryption with authentication-before-publication.
- Safe no-overwrite output handling and atomic output publication.
- New modules: `file_format.py`, `kdf.py`, `errors.py`, and `version.py`.
- Comprehensive test suite for cryptography, streaming, and compatibility.

### Changed
- New encryption now emits the v1.1 container format (instead of legacy).
- File operations now use streaming (no whole-file buffering).
- Output files are not silently overwritten by default.
- Failed decryption removes temporary plaintext and does not publish output.
- CLI now displays application version and clearer error messages.

### Compatibility
- Full backward compatibility with LockByte v1.0.0 encrypted files.
- Legacy v1.0 layout and PBKDF2-HMAC-SHA256 preserved only for reading.
- New encryption never emits the legacy format.
- Existing v1.0 data is not automatically migrated or overwritten.

### Documentation
- Updated `README.md` with v1.1 features, installation, and usage.
- Added `FORMAT.md` with complete v1.1 format specification.
- Added this changelog.

## [1.0.0] - 2026-05-12

### Added
- AES-256-GCM military-grade authenticated encryption.
- Text encryption/decryption with hexadecimal output.
- File encryption/decryption for any file type (PDF, images, documents, etc.).
- Interactive CLI menu with 5 options (Encrypt/Decrypt text/files, Exit).
- Password-based key derivation using PBKDF2-HMAC-SHA256 with 100,000 iterations.
- Tamper detection with 16-byte GCM authentication tag.
- Cross-platform support (Windows, Linux, macOS).
- Complete documentation in `README.md`.
- Simple installation with `pip install -r requirements.txt`.

### Features
- **Text Encryption:** Enter any text and receive encrypted hex output.
- **File Encryption:** Protect any file with `.encrypted` extension.
- **Password-Based:** Use memorable passwords instead of complex keys.
- **Tamper Detection:** Automatically detects corrupted or modified data.