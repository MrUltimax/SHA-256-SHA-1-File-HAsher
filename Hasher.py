import hashlib
import hmac
import fnmatch
import json
import argparse
import logging
import os
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

BASELINE = "baseline.json"
WATCH_CONFIG = Path(__file__).with_name("watch_config.json")
DEFAULT_HMAC_KEY = Path.home() / ".file_hasher_hmac_key"
BASELINE_FORMAT_VERSION = 1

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


def _watch_path_is_ignored(relative_path: str, patterns: Sequence[str]) -> bool:
    return any(
        fnmatch.fnmatch(relative_path, pattern)
        or any(fnmatch.fnmatch(part, pattern) for part in relative_path.split("/"))
        for pattern in patterns
    )


def load_watch_config(config_path: Path) -> list[str]:
    with config_path.open("r", encoding="utf-8") as config_file:
        config = json.load(config_file)
    if not isinstance(config, dict):
        raise ValueError(f"Invalid watch config format: {config_path}")
    patterns = config.get("ignore_patterns")
    if not isinstance(patterns, list) or not all(
        isinstance(pattern, str) for pattern in patterns
    ):
        raise ValueError(
            f"Watch config must contain an 'ignore_patterns' list of strings: {config_path}"
        )
    return patterns


def build_watch_snapshot(
    target_dir: Path,
    ignore_patterns: Sequence[str],
    logger: logging.Logger,
    previous: dict[str, dict[str, str | int]] | None = None,
    log_path: Path | None = None,
) -> dict[str, dict[str, str | int]]:
    if not target_dir.is_dir():
        raise ValueError(f"Not a directory: {target_dir}")

    target_dir = target_dir.resolve()
    snapshot: dict[str, dict[str, str | int]] = {}
    inaccessible_directories: list[Path] = []
    log_path_key = (
        os.path.normcase(os.path.abspath(log_path)) if log_path is not None else None
    )

    def log_walk_error(error: OSError) -> None:
        logger.warning("Unable to scan %s: %s", error.filename, error)
        if error.filename:
            inaccessible_directories.append(Path(error.filename))

    for root, directories, filenames in os.walk(
        target_dir, onerror=log_walk_error
    ):
        root_path = Path(root)
        relative_root = root_path.relative_to(target_dir).as_posix()
        if relative_root == ".":
            relative_root = ""
        directories[:] = [
            directory
            for directory in directories
            if not _watch_path_is_ignored(
                f"{relative_root}/{directory}".lstrip("/"), ignore_patterns
            )
        ]

        for filename in filenames:
            file_path = root_path / filename
            relative_path = file_path.relative_to(target_dir).as_posix()
            is_log_file = (
                log_path_key is not None
                and os.path.normcase(os.path.abspath(file_path)) == log_path_key
            )
            if relative_path != BASELINE and (
                is_log_file
                or _watch_path_is_ignored(relative_path, ignore_patterns)
            ):
                continue
            try:
                digest = hash_file(file_path, "sha256")
                stat = file_path.stat()
            except FileNotFoundError as error:
                logger.warning("File disappeared while scanning %s: %s", relative_path, error)
                continue
            except PermissionError as error:
                logger.warning("Permission denied while scanning %s: %s", relative_path, error)
                if previous is not None and relative_path in previous:
                    snapshot[relative_path] = previous[relative_path]
                continue
            except OSError as error:
                logger.warning("Unable to scan %s: %s", relative_path, error)
                if previous is not None and relative_path in previous:
                    snapshot[relative_path] = previous[relative_path]
                continue
            snapshot[relative_path] = {
                "hash": digest,
                "size": stat.st_size,
                "modified_time": datetime.fromtimestamp(
                    stat.st_mtime, timezone.utc
                ).isoformat(timespec="microseconds").replace("+00:00", "Z"),
            }

    if previous is not None:
        for inaccessible_directory in inaccessible_directories:
            try:
                relative_directory = inaccessible_directory.resolve().relative_to(
                    target_dir
                ).as_posix()
            except ValueError:
                continue
            if relative_directory == ".":
                snapshot.update(
                    {path: entry for path, entry in previous.items() if path not in snapshot}
                )
                continue
            prefix = f"{relative_directory.rstrip('/')}/"
            for path, entry in previous.items():
                if path == relative_directory or path.startswith(prefix):
                    snapshot.setdefault(path, entry)

    return snapshot


def watch_directory(
    target_dir: Path,
    interval: float,
    ignore_patterns: Sequence[str],
    logger: logging.Logger,
    log_path: Path,
    key_path: Path,
) -> None:
    key_path = _key_path_outside_target(target_dir, key_path)
    previous = build_watch_snapshot(
        target_dir, ignore_patterns, logger, log_path=log_path
    )
    if BASELINE in previous:
        load_baseline(target_dir, key_path)
    print(f"Watching {target_dir} every {interval:g} seconds. Press Ctrl+C to stop.")
    while True:
        time.sleep(interval)
        current = build_watch_snapshot(
            target_dir,
            ignore_patterns,
            logger,
            previous=previous,
            log_path=log_path,
        )
        changes = compare_snapshots(current, previous)
        for category in ("added", "modified", "deleted"):
            for file_path in changes[category]:
                message = f"{category.title()}: {file_path}"
                logger.info(message)
                if sys.stdout.isatty():
                    print(f"\033[93m[CHANGE]\033[0m {message}")
                else:
                    print(f"[CHANGE] {message}")
                if file_path == BASELINE:
                    try:
                        load_baseline(target_dir, key_path)
                    except (OSError, ValueError) as error:
                        tamper_message = (
                            f"Baseline integrity verification failed: {error}"
                        )
                        logger.error(tamper_message)
                        if sys.stdout.isatty():
                            print(f"\033[91m[TAMPER]\033[0m {tamper_message}")
                        else:
                            print(f"[TAMPER] {tamper_message}")
        previous = current


def _key_path_outside_target(target_dir: Path, key_path: Path) -> Path:
    target_path = target_dir.resolve()
    resolved_key_path = key_path.expanduser().resolve()
    try:
        resolved_key_path.relative_to(target_path)
    except ValueError:
        return resolved_key_path
    raise ValueError("The HMAC key file must be outside the baseline folder.")


def _load_hmac_key(key_path: Path, create: bool) -> bytes:
    try:
        key = key_path.read_bytes()
    except FileNotFoundError:
        if not create:
            raise ValueError(
                f"HMAC key file not found: {key_path}. Create a baseline first "
                "or provide the key file used to sign it."
            )
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        try:
            descriptor = os.open(
                key_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                0o600,
            )
            with os.fdopen(descriptor, "wb") as key_file:
                key_file.write(key)
        except FileExistsError:
            key = key_path.read_bytes()
    if not key:
        raise ValueError(f"HMAC key file is empty: {key_path}")
    return key


def _canonical_baseline_payload(files: dict[str, object]) -> bytes:
    payload = {"version": BASELINE_FORMAT_VERSION, "files": files}
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def save_baseline(                  #this fn save baseline sanpshot as json.
    target_dir: Path,
    baseline: dict[str, object],
    key_path: Path = DEFAULT_HMAC_KEY,
) -> None:
    key_path = _key_path_outside_target(target_dir, key_path)
    key = _load_hmac_key(key_path, create=True)
    payload = {
        "version": BASELINE_FORMAT_VERSION,
        "files": baseline,
    }
    signature = hmac.new(
        key, _canonical_baseline_payload(baseline), hashlib.sha256
    ).hexdigest()
    baseline_path = target_dir / BASELINE
    with baseline_path.open("w", encoding="utf-8") as f:
        json.dump({**payload, "hmac_sha256": signature}, f, indent=4)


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


def load_baseline(
    target_dir: Path, key_path: Path = DEFAULT_HMAC_KEY
) -> dict[str, object]:
    key_path = _key_path_outside_target(target_dir, key_path)
    baseline_path = target_dir / BASELINE
    with baseline_path.open("r", encoding="utf-8") as f:
        signed_baseline = json.load(f)
    if (
        not isinstance(signed_baseline, dict)
        or set(signed_baseline) != {"version", "files", "hmac_sha256"}
        or isinstance(signed_baseline.get("version"), bool)
        or signed_baseline.get("version") != BASELINE_FORMAT_VERSION
        or not isinstance(signed_baseline.get("files"), dict)
        or not isinstance(signed_baseline.get("hmac_sha256"), str)
    ):
        raise ValueError(
            f"Unsigned or invalid baseline format: {baseline_path}. "
            "Create a new baseline to sign it."
        )

    files = signed_baseline["files"]
    signature = signed_baseline["hmac_sha256"]
    if len(signature) != 64 or any(
        character not in "0123456789abcdefABCDEF" for character in signature
    ):
        raise ValueError(f"Invalid baseline HMAC signature: {baseline_path}")
    key = _load_hmac_key(key_path, create=False)
    expected_signature = hmac.new(
        key, _canonical_baseline_payload(files), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature.lower(), expected_signature):
        raise ValueError(f"Baseline HMAC verification failed: {baseline_path}")
    return validate_baseline(files, baseline_path)


def check_baseline(
    target_dir: Path, key_path: Path = DEFAULT_HMAC_KEY
) -> dict[str, list[str]]:
    baseline = load_baseline(target_dir, key_path)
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
    watch_parser = subparsers.add_parser(
        "watch",
        help="Monitor a folder for changes",
        description="Poll a folder and report added, modified, and deleted files.",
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
        command_parser.add_argument(
            "--key-file",
            type=Path,
            default=DEFAULT_HMAC_KEY,
            help=f"HMAC key file outside the baseline folder (default: {DEFAULT_HMAC_KEY})",
        )
    watch_parser.add_argument(
        "directory",
        nargs="?",
        type=Path,
        default=Path("test"),
        metavar="folder",
        help="Folder to monitor (default: test)",
    )
    watch_parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Seconds between scans (default: 2)",
    )
    watch_parser.add_argument(
        "--config",
        type=Path,
        default=WATCH_CONFIG,
        help=f"JSON config file (default: {WATCH_CONFIG})",
    )
    watch_parser.add_argument(
        "--key-file",
        type=Path,
        default=DEFAULT_HMAC_KEY,
        help=f"HMAC key file outside the monitored folder (default: {DEFAULT_HMAC_KEY})",
    )
    watch_parser.add_argument("-?", action="help", help="Show this help message and exit")

    args = parser.parse_args(argv)
    try:
        if args.command == "baseline":
            baseline = build_snapshot(args.directory)
            save_baseline(args.directory, baseline, args.key_file)
            print(f"Baseline saved to {args.directory / BASELINE}")
            print(f"HMAC key file: {args.key_file.expanduser()}")
            return 0

        if args.command == "watch":
            if args.interval <= 0:
                raise ValueError("Watch interval must be greater than zero.")
            ignore_patterns = load_watch_config(args.config)
            log_path = Path.cwd() / "filewatch.log"
            log_handler = logging.FileHandler(
                log_path, encoding="utf-8"
            )
            log_handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(message)s")
            )
            logger = logging.getLogger("filewatch")
            logger.setLevel(logging.INFO)
            logger.propagate = False
            logger.addHandler(log_handler)
            try:
                watch_directory(
                    args.directory,
                    args.interval,
                    ignore_patterns,
                    logger,
                    log_path,
                    args.key_file,
                )
            except KeyboardInterrupt:
                print("\nMonitoring stopped.")
                return 0
            finally:
                logger.removeHandler(log_handler)
                log_handler.close()

        baseline = load_baseline(args.directory, args.key_file)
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
    if arguments and arguments[0] in ("baseline", "check", "watch"):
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





