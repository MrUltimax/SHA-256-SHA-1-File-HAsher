import hashlib
import argparse
import sys
from pathlib import Path
from typing import Sequence


def SHA256(file_path):
    """
    Calculates the SHA256 hash of a file.

    Args:
        file_path (str or Path): The path to the file.

    Returns:
        str: The SHA256 hash of the file in hexadecimal format.
    """
    file_path = Path(file_path)     # Convert to Path object if it's a string
    if not file_path.is_file():
        raise ValueError(f"Path {file_path} is not valid file.")

    sha256_hash = hashlib.sha256()      # Create a new sha256 hash object
    with file_path.open("rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)

    return sha256_hash.hexdigest()

def SHA1(file_path):
    """
    Calculates the SHA-1 hash of a file.

    Args:
        file_path (str or Path): The path to the file.

    Returns:
        str: The SHA-1 hash of the file in hexadecimal format.
    """
    file_path = Path(file_path) # Convert to Path object if it's a string
    if not file_path.is_file():
        raise ValueError(f"The path {file_path} is not a valid file.")

    sha1_hash = hashlib.sha1()      # Create a new sha1 hash object
    with file_path.open("rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha1_hash.update(byte_block)

    return sha1_hash.hexdigest()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Calculate the SHA-1 or SHA-256 hash of one or more files.",
        usage="Hasher.py [-a {sha1,sha256}] [-h | -?] filepath [filepath ...]",
        epilog="Example: Hasher.py -a sha256 test.txt",
    )
    parser.add_argument(
        "-?",
        action="help",
        help="Show this help message and exit",
    )
    parser.add_argument(
        "-a",
        "--algorithm",
        choices=("sha1", "sha256"),
        default="sha256",
        help="Hash algorithm (default: sha256)",
    )
    parser.add_argument("files", nargs="+", help="File(s) or folder(s) to hash")
    args = parser.parse_args(argv)
    hash_file = SHA1 if args.algorithm == "sha1" else SHA256

    file_paths = []   # List to store valid file paths
    failed = False
    for file_name in args.files:        # Loop through each file or folder provided in the command line arguments
        path = Path(file_name)
        try:
            if path.is_dir():
                folder_files = sorted(file for file in path.rglob("*") if not file.is_dir())
                if not folder_files:
                    raise ValueError(f"No files found in folder: {path}")
                file_paths.extend(folder_files)
            else:
                file_paths.append(path)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            failed = True

    for file_path in file_paths:        # Loop through the list of valid file paths
        try:
            print(f"{hash_file(file_path)}  {file_path}")
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            failed = True

    return 1 if failed else 0


if __name__ == "__main__":      # Main entry point
    raise SystemExit(main())





