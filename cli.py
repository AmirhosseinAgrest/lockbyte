"""Command-line interface for LockByte.

The CLI parses arguments, acquires passwords, and dispatches to the
application layer.  It does not implement encryption.
"""

from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path
from typing import Optional, Sequence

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
from errors import (
    AuthenticationError,
    FormatError,
    KDFError,
    LockByteError,
    PasswordError,
    PasswordInputError,
    PathError,
    TextDecodingError,
    UserInputError,
)
from exit_codes import (
    AUTH_ERROR,
    CANCELLED,
    FORMAT_ERROR,
    INTERNAL_ERROR,
    IO_ERROR,
    SUCCESS,
    USAGE_ERROR,
)
from password import read_password
from version import __version__


class Output:
    """Stdout/stderr helper honoring quiet and verbose flags."""

    def __init__(self, quiet: bool = False, verbose: bool = False) -> None:
        self.quiet = quiet
        self.verbose = verbose

    def info(self, message: str) -> None:
        if not self.quiet:
            print(message, file=sys.stderr)

    def detail(self, message: str) -> None:
        if self.verbose and not self.quiet:
            print(message, file=sys.stderr)

    def error(self, message: str) -> None:
        print(message, file=sys.stderr)

    def result(self, message: str) -> None:
        """Non-secret status on stdout; suppressed in quiet mode."""
        if not self.quiet:
            print(message)

    def data(self, message: str) -> None:
        """Primary textual result (hex or plaintext).  Never suppressed."""
        print(message)

    def data_exact(self, text: str) -> None:
        """Write decrypted text without adding a newline when redirected."""
        try:
            if sys.stdout.isatty():
                print(text)
                return
            sys.stdout.write(text)
            sys.stdout.flush()
        except UnicodeEncodeError as exc:
            raise OSError(
                "Cannot write decrypted text using the current output encoding."
            ) from exc


class LockByteArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(USAGE_ERROR, f"lockbyte: error: {message}\n")


class _RejectPasswordAction(argparse.Action):
    """Reject --password without echoing the supplied value."""

    def __call__(self, parser, namespace, values, option_string=None):
        del namespace, values, option_string
        parser.error("Passwords cannot be passed as command-line arguments")


def _add_mode_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Suppress informational output; errors are still reported",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Show additional non-sensitive status information",
    )
    parser.add_argument(
        "--password",
        nargs="?",
        const="",
        action=_RejectPasswordAction,
        help=argparse.SUPPRESS,
    )


def _add_output_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        help="Write the result to PATH instead of the default location",
    )
    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Overwrite PATH if it already exists (never the default)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = LockByteArgumentParser(
        prog="lockbyte",
        description=(
            "LockByte encrypts and decrypts text and files using AES-256-GCM "
            "and Argon2id.  Run with no arguments to start interactive mode."
        ),
        epilog=(
            "examples:\n"
            "  lockbyte\n"
            "  lockbyte encrypt file secret.pdf\n"
            "  lockbyte encrypt file secret.pdf -o secret.pdf.lkb\n"
            "  lockbyte decrypt file secret.encrypted.pdf -o secret.pdf\n"
            "  lockbyte encrypt text\n"
            "  echo 'message' | lockbyte encrypt text > message.hex\n"
            "\n"
            "Passwords are read from a hidden prompt.  They cannot be passed "
            "as command-line arguments.\n"
            "Existing output files are never overwritten unless --force is given."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"LockByte {__version__}",
        help="Show the application version and exit",
    )
    _add_mode_options(parser)

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    encrypt = subparsers.add_parser(
        "encrypt",
        help="Encrypt text or a file",
        description="Encrypt text or a file into a LockByte v1.1 container.",
    )
    _add_mode_options(encrypt)
    encrypt_sub = encrypt.add_subparsers(
        dest="target",
        metavar="TARGET",
        required=True,
    )

    encrypt_text_parser = encrypt_sub.add_parser(
        "text",
        help="Encrypt text from a prompt or stdin",
        description=(
            "Encrypt Unicode text and write the ciphertext as hexadecimal.  "
            "If standard input is a terminal, the text is requested "
            "interactively; otherwise the complete stdin stream is encrypted.  "
            "The password is always requested through a hidden prompt."
        ),
    )
    _add_mode_options(encrypt_text_parser)
    _add_output_options(encrypt_text_parser)

    encrypt_file_parser = encrypt_sub.add_parser(
        "file",
        help="Encrypt a file",
        description=(
            "Encrypt a file to a LockByte v1.1 container using streaming "
            "AES-256-GCM.  The default output path inserts \".encrypted\" "
            "before the original suffix (report.pdf → report.encrypted.pdf).  "
            "Existing destinations are not overwritten unless --force is given.  "
            "The input and output paths must not resolve to the same file."
        ),
    )
    _add_mode_options(encrypt_file_parser)
    encrypt_file_parser.add_argument(
        "input_path",
        metavar="INPUT",
        help="Path of the file to encrypt",
    )
    _add_output_options(encrypt_file_parser)

    decrypt = subparsers.add_parser(
        "decrypt",
        help="Decrypt text or a file",
        description=(
            "Decrypt a LockByte v1.1 container or a legacy v1.0 ciphertext."
        ),
    )
    _add_mode_options(decrypt)
    decrypt_sub = decrypt.add_subparsers(
        dest="target",
        metavar="TARGET",
        required=True,
    )

    decrypt_text_parser = decrypt_sub.add_parser(
        "text",
        help="Decrypt hexadecimal text from a prompt or stdin",
        description=(
            "Decrypt hexadecimal ciphertext produced by text encryption.  "
            "If standard input is a terminal, the hex is requested "
            "interactively; otherwise the complete stdin stream is read.  "
            "The password is requested through a hidden prompt and is not "
            "confirmed."
        ),
    )
    _add_mode_options(decrypt_text_parser)
    _add_output_options(decrypt_text_parser)

    decrypt_file_parser = decrypt_sub.add_parser(
        "file",
        help="Decrypt a file",
        description=(
            "Decrypt a LockByte v1.1 or legacy v1.0 file.  Plaintext is "
            "written to a temporary file and published only after "
            "authentication succeeds.  The default output path removes the "
            "first \".encrypted\" marker, or inserts \".decrypted\" if that "
            "marker is absent.  Existing destinations are not overwritten "
            "unless --force is given."
        ),
    )
    _add_mode_options(decrypt_file_parser)
    decrypt_file_parser.add_argument(
        "input_path",
        metavar="INPUT",
        help="Path of the encrypted file",
    )
    _add_output_options(decrypt_file_parser)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the LockByte CLI.  Returns a process exit code."""
    if argv is None:
        argv = sys.argv[1:]
    else:
        argv = list(argv)

    if not argv:
        return _run_interactive()

    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return _system_exit_code(exc)

    quiet = bool(getattr(args, "quiet", False))
    verbose = bool(getattr(args, "verbose", False))
    if quiet and verbose:
        print(
            "lockbyte: error: --quiet and --verbose cannot be used together",
            file=sys.stderr,
        )
        return USAGE_ERROR

    if getattr(args, "command", None) is None:
        return _run_interactive()

    out = Output(quiet=quiet, verbose=verbose)
    try:
        if args.command == "encrypt" and args.target == "text":
            return _cmd_encrypt_text(args, out)
        if args.command == "encrypt" and args.target == "file":
            return _cmd_encrypt_file(args, out)
        if args.command == "decrypt" and args.target == "text":
            return _cmd_decrypt_text(args, out)
        if args.command == "decrypt" and args.target == "file":
            return _cmd_decrypt_file(args, out)
        print("lockbyte: error: unknown command", file=sys.stderr)
        return USAGE_ERROR
    except KeyboardInterrupt:
        print("\nOperation cancelled.", file=sys.stderr)
        return CANCELLED
    except BrokenPipeError:
        _suppress_broken_pipe()
        return SUCCESS
    except Exception as exc:
        return _report_exception(exc, out)


def _run_interactive() -> int:
    from cli_menu import run as run_interactive

    return run_interactive()


def _system_exit_code(exc: SystemExit) -> int:
    code = exc.code
    if code is None:
        return SUCCESS
    if isinstance(code, int):
        return code
    return USAGE_ERROR


def _cmd_encrypt_text(args: argparse.Namespace, out: Output) -> int:
    plaintext = _read_text_payload("Enter text to encrypt: ")
    output_path = _optional_output_path(args)
    _prepare_text_output(output_path, args.force)
    password = read_password(confirm=True, allow_empty=False)
    out.detail("Encrypting text.")
    ciphertext = encrypt_text(plaintext, password)
    hex_text = ciphertext.hex()
    _emit_text_result(hex_text, output_path, args.force, out, label="Encrypted data (hex)")
    out.info("Encryption successful.")
    return SUCCESS


def _cmd_decrypt_text(args: argparse.Namespace, out: Output) -> int:
    hex_input = _read_text_payload("Enter encrypted data (hex): ").strip()
    if not hex_input:
        raise UserInputError("Encrypted data cannot be empty.")
    try:
        encrypted = parse_hex(hex_input)
    except ValueError as exc:
        raise UserInputError(str(exc)) from exc
    output_path = _optional_output_path(args)
    _prepare_text_output(output_path, args.force)
    password = read_password(confirm=False, allow_empty=True)
    out.detail("Decrypting text.")
    plaintext = decrypt_text(encrypted, password)
    _emit_text_result(
        plaintext,
        output_path,
        args.force,
        out,
        label="Decrypted text",
        exact=True,
    )
    out.info("Decryption successful.")
    return SUCCESS


def _cmd_encrypt_file(args: argparse.Namespace, out: Output) -> int:
    source = Path(args.input_path).expanduser()
    destination = Path(args.output).expanduser() if args.output else Path(
        default_encrypted_output_path(source)
    )
    _prepare_file_paths(source, destination, args.force)
    password = read_password(confirm=True, allow_empty=False)
    out.detail(f"Encrypting file: {source}")
    out.detail(f"Output: {destination}")
    result = encrypt_file(source, password, destination, overwrite=args.force)
    if source.exists() and Path(result).exists():
        out.detail(f"Original size: {source.stat().st_size} bytes")
        out.detail(f"Encrypted size: {Path(result).stat().st_size} bytes")
    out.info("File encrypted successfully.")
    out.result(result)
    return SUCCESS


def _cmd_decrypt_file(args: argparse.Namespace, out: Output) -> int:
    source = Path(args.input_path).expanduser()
    destination = Path(args.output).expanduser() if args.output else Path(
        default_decrypted_output_path(source)
    )
    _prepare_file_paths(source, destination, args.force)
    password = read_password(confirm=False, allow_empty=True)
    out.detail(f"Decrypting file: {source}")
    out.detail(f"Output: {destination}")
    result = decrypt_file(source, password, destination, overwrite=args.force)
    if Path(result).exists():
        out.detail(f"Decrypted size: {Path(result).stat().st_size} bytes")
    out.info("File decrypted successfully.")
    out.result(result)
    return SUCCESS


def _read_text_payload(prompt: str) -> str:
    try:
        if sys.stdin.isatty():
            return input(prompt)
        return sys.stdin.read()
    except EOFError as exc:
        raise UserInputError("Input ended unexpectedly.") from exc
    except UnicodeDecodeError as exc:
        raise UserInputError("Input is not valid UTF-8 text.") from exc


def _optional_output_path(args: argparse.Namespace) -> Optional[Path]:
    if not args.output:
        return None
    return Path(args.output).expanduser()


def _prepare_text_output(output_path: Optional[Path], force: bool) -> None:
    if output_path is None:
        return
    if output_path.exists() and not force:
        raise FileExistsError(f"Output file already exists: {output_path}")


def _prepare_file_paths(source: Path, destination: Path, force: bool) -> None:
    if not source.exists():
        raise FileNotFoundError(f"File not found: {source}")
    if not source.is_file():
        raise PathError("Input path is not a regular file.")
    try:
        same_file = source.expanduser().resolve(strict=False) == destination.expanduser().resolve(
            strict=False
        )
    except OSError as exc:
        raise OSError(f"Cannot resolve path: {exc}") from exc
    if same_file:
        raise PathError("Input and output paths must be different.")
    if destination.exists() and not force:
        raise FileExistsError(f"Output file already exists: {destination}")


def _emit_text_result(
    text: str,
    output_path: Optional[Path],
    force: bool,
    out: Output,
    *,
    label: str,
    exact: bool = False,
) -> None:
    if output_path is None:
        if exact:
            out.data_exact(text)
        else:
            out.data(text)
        return
    save_bytes(output_path, text.encode("utf-8"), overwrite=force)
    out.info(f"{label} written to {output_path}")
    out.result(str(output_path))


def _report_exception(exc: BaseException, out: Output) -> int:
    if isinstance(exc, AuthenticationError):
        out.error("Authentication failed.")
        out.error(
            "The password may be incorrect or the encrypted data may have been modified."
        )
        return AUTH_ERROR
    if isinstance(exc, FormatError):
        out.error("Invalid or corrupted encrypted container.")
        out.error(str(exc))
        return FORMAT_ERROR
    if isinstance(exc, TextDecodingError):
        out.error(str(exc))
        return USAGE_ERROR
    if isinstance(exc, PasswordInputError):
        out.error(str(exc))
        return IO_ERROR
    if isinstance(exc, PasswordError):
        out.error(str(exc))
        return USAGE_ERROR
    if isinstance(exc, UserInputError):
        out.error(str(exc))
        return USAGE_ERROR
    if isinstance(exc, PathError):
        out.error(str(exc))
        return IO_ERROR
    if isinstance(exc, FileNotFoundError):
        out.error(str(exc))
        return IO_ERROR
    if isinstance(exc, FileExistsError):
        out.error(str(exc))
        out.error("Use --force to overwrite the existing file.")
        return IO_ERROR
    if isinstance(exc, PermissionError):
        out.error(f"Permission denied: {exc.filename or exc}")
        return IO_ERROR
    if isinstance(exc, IsADirectoryError):
        out.error(str(exc))
        return IO_ERROR
    if isinstance(exc, OSError):
        out.error(f"Input/output error: {exc}")
        return IO_ERROR
    if isinstance(exc, KDFError):
        out.error("Password key derivation failed.")
        return INTERNAL_ERROR
    if isinstance(exc, LockByteError):
        out.error(str(exc))
        return INTERNAL_ERROR
    if isinstance(exc, ValueError) and str(exc) in {
        "Input and output paths must be different.",
        "Input path is not a regular file.",
    }:
        out.error(str(exc))
        return IO_ERROR
    if isinstance(exc, UnicodeDecodeError):
        out.error("Input is not valid UTF-8 text.")
        return USAGE_ERROR
    if isinstance(exc, (TypeError, ValueError)):
        out.error(str(exc))
        return USAGE_ERROR
    out.error("An unexpected error occurred.")
    if out.verbose:
        traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
    return INTERNAL_ERROR


def _suppress_broken_pipe() -> None:
    try:
        sys.stdout.close()
    except OSError:
        pass
