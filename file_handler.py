import os
from pathlib import Path


def read_file(file_path: str) -> bytes:
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")
    
    with open(path, 'rb') as f:
        return f.read()


def write_file(file_path: str, data: bytes) -> None:
    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(path, 'wb') as f:
        f.write(data)


def get_output_path(input_path: str, suffix: str) -> str:
    path = Path(input_path)
    return str(path.parent / f"{path.stem}{suffix}{path.suffix}")