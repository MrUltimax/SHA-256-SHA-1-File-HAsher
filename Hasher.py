import hashlib
import json
import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

BASELINE = "baseline.json"

parser = argparse.ArgumentParser(description="File hasher")
parser.add_argument("file", nargs="?", help="File to hash")
parser.add_argument("--algorithm", choices=["sha1", "sha256"], default="sha256", help="Hash algorithm to use")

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

def hash_file(file_path: Path, algorithm: str) -> str:      #Calculates the hash of a file using the specified algorithm (SHA-1 or SHA-256).
    if algorithm == "sha256":
        hasher = hashlib.sha256()
    elif algorithm == "sha1":
        hasher = hashlib.sha1()
    else:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    with file_path.open("rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            hasher.update(byte_block)
    return hasher.hexdigest()


def build_snapshot(                 #this fn will build snapshot of the files in the directory.
    target_dir: Path, algorithm: str = "sha256"
) -> dict[str, dict[str, str | int]]:
    if not target_dir.is_dir():
        raise ValueError(f"Not a directory: {target_dir}")

    snapshot = {}
    baseline_path = target_dir / BASELINE
    for file_path in sorted(target_dir.rglob("*")):
        if file_path.is_file() and file_path != baseline_path:
            digest = hash_file(file_path, algorithm)
            stat = file_path.stat()
            snapshot[file_path.relative_to(target_dir).as_posix()] = {
                "hash": digest,
                "size": stat.st_size,
                "modified_time": datetime.fromtimestamp(
                    stat.st_mtime, timezone.utc
                ).isoformat(timespec="microseconds").replace("+00:00", "Z"),
            }
    return snapshot


def save_baseline(                  #this fn save baseline sanpshot as json.
    target_dir: Path, baseline: dict[str, dict[str, str | int]]
) -> None:
    baseline_path = target_dir / BASELINE
    with baseline_path.open("w", encoding="utf-8") as f:
        json.dump(baseline, f, indent=4)


def snapshot_entries_match(                             #it checks if entries in snapshot matches or not.
    current: dict[str, str | int], baseline: object
) -> bool:
    if isinstance(baseline, str):
        return current["hash"] == baseline
    if not isinstance(baseline, dict):
        return False
    return all(current.get(key) == value for key, value in baseline.items())


def compare_snapshots(                              #this fn compares current snapshot with baseline snapshot.
    current: dict[str, dict[str, str | int]],
    baseline: dict[str, object],
) -> dict[str, list[str]]:
    current_paths = set(current)
    baseline_paths = set(baseline)
    return {
        "added": sorted(current_paths - baseline_paths),
        "modified": sorted(
            path
            for path in current_paths & baseline_paths
            if not snapshot_entries_match(current[path], baseline[path])
        ),
        "deleted": sorted(baseline_paths - current_paths),
    }


def validate_baseline(baseline: object, baseline_path: Path) -> dict[str, object]:          #this will validate the baseline, since metadata is to be added.
    if not isinstance(baseline, dict):
        raise ValueError(f"Invalid baseline format: {baseline_path}")

    for path, entry in baseline.items():
        if not isinstance(path, str):
            raise ValueError(f"Invalid baseline format: {baseline_path}")
        if isinstance(entry, str):
            continue
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("hash"), str)
            or isinstance(entry.get("size"), bool)
            or not isinstance(entry.get("size"), int)
            or entry["size"] < 0
            or not isinstance(entry.get("modified_time"), str)
            or set(entry) != {"hash", "size", "modified_time"}
        ):
            raise ValueError(f"Invalid baseline format: {baseline_path}")
    return baseline


def load_baseline(target_dir: Path) -> dict[str, object]:
    baseline_path = target_dir / BASELINE
    with baseline_path.open("r", encoding="utf-8") as f:
        return validate_baseline(json.load(f), baseline_path)


def check_baseline(target_dir: Path) -> dict[str, list[str]]:
    baseline = load_baseline(target_dir)
    return compare_snapshots(build_snapshot(target_dir), baseline)


def metadata_value(entry: object, key: str) -> str:         #This fn will check metadata value of the file.
    if isinstance(entry, dict):
        value = entry.get(key)
        if value is not None:
            return f"{value} bytes" if key == "size" else str(value)
    return "unknown"


def print_change_metadata(current: object, baseline: object = None) -> None:        #This fn will print changes in metadata of the file.
    size = metadata_value(current, "size")
    modified_time = metadata_value(current, "modified_time")
    if baseline is not None:
        size = f"{metadata_value(baseline, 'size')} -> {size}"
        modified_time = (
            f"{metadata_value(baseline, 'modified_time')} -> {modified_time}"
        )
    print(f"    Size: {size}; Modified: {modified_time}")


def _snapshot_command(argv: Sequence[str]) -> int:                  #Command-line interface for the snapshot functionality.
    parser = argparse.ArgumentParser(
        prog="Hasher.py",
        description="Create or check a SHA-256 file baseline.",
    )
    parser.add_argument(
        "-?",
        action="help",
        help="Show this help message and exit",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Save a new baseline",
        description="Hash all files and save the baseline as baseline.json.",
    )
    check_parser = subparsers.add_parser(
        "check",
        help="Compare files with an existing baseline",
        description="Report added, modified, and deleted files.",
    )
    for command_parser in (baseline_parser, check_parser):
        command_parser.add_argument(
            "directory",
            nargs="?",
            type=Path,
            default=Path("test"),
            metavar="folder",
            help="Folder to scan (default: test)",
        )
        command_parser.add_argument(
            "-?",
            action="help",
            help="Show this help message and exit",
        )

    args = parser.parse_args(argv)
    try:
        if args.command == "baseline":
            baseline = build_snapshot(args.directory)
            save_baseline(args.directory, baseline)
            print(f"Baseline saved to {args.directory / BASELINE}")
            return 0

        baseline = load_baseline(args.directory)
        current = build_snapshot(args.directory)
        changes = compare_snapshots(current, baseline)
        for category in ("added", "modified", "deleted"):
            print(f"{category.title()} files:")
            files = changes[category]
            for file_path in files:
                print(f"  {file_path}")
                if category == "added":
                    print_change_metadata(current[file_path])
                elif category == "modified":
                    print_change_metadata(current[file_path], baseline[file_path])
                else:
                    print_change_metadata(baseline[file_path])
            if not files:
                print("  (none)")
        return 0
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] in ("baseline", "check"):
        return _snapshot_command(arguments)

    parser = argparse.ArgumentParser(
        description="Calculate the SHA-1 or SHA-256 hash of one or more files.",
        usage="Hasher.py [-a {sha1,sha256}] [-h | -?] filepath [filepath ...]",
        epilog="Example: Hasher.py -a sha256 test.txt",
    )
    parser.add_argument(                #This is Help Argument
        "-?",
        action="help",
        help="Show this help message and exit",
    )
    parser.add_argument(                #Algorithm Argument is here
        "-a",
        "--algorithm",
        choices=("sha1", "sha256"),
        default="sha256",
        help="Hash algorithm (default: sha256)",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version="Hasher.py 1.0",
        help="Show program's version number and exit",
    )
    parser.add_argument("files", nargs="+", help="File(s) or folder(s) to hash")
    args = parser.parse_args(arguments)
    hash_file = SHA1 if args.algorithm == "sha1" else SHA256

    file_paths = []                      # List to store valid file paths
    failed = False
    for file_name in args.files:     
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


if __name__ == "__main__":              # Main entry point
    raise SystemExit(main())





