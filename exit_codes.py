"""LockByte process exit codes.

These values are part of the command-line interface.  They are deterministic
and are intended for scripts as well as interactive use.

0    Success
1    Unexpected internal error
2    Invalid command-line usage or invalid user input
3    Authentication failure (wrong password or modified ciphertext)
4    Invalid or corrupted encrypted container
5    Filesystem or input/output error
130  Operation cancelled (SIGINT / Ctrl+C)
"""

SUCCESS = 0
INTERNAL_ERROR = 1
USAGE_ERROR = 2
AUTH_ERROR = 3
FORMAT_ERROR = 4
IO_ERROR = 5
CANCELLED = 130
