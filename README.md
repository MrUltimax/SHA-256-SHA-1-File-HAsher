# SHA-256 and SHA-1 File Hasher

A command-line tool that calculates SHA-256 or SHA-1 hashes for files and folders.

## Requirements

- Python 3.10 or later
- No third-party packages

## Usage

Run these commands from the folder containing `Hasher.py`:

```powershell
python Hasher.py [options] <file-or-folder> [<file-or-folder> ...]
```

Create a SHA-256 baseline for files under `test` (including subfolders), then
compare the folder against that saved baseline:

```powershell
python Hasher.py baseline
python Hasher.py check
```

The baseline is saved as `test/baseline.json` and records each file's hash,
size in bytes, and UTC modified time. Both commands accept an optional folder
path, for example `python Hasher.py baseline path\to\test-folder`.
The check command reports added, modified, and deleted files separately, with
size and modified time for each file (old and current values for modified
files). Existing hash-only baselines are also accepted.
Use `python Hasher.py baseline --help` or `python Hasher.py check --help` to
view command-specific options.

- SHA-256 is the default

- Choose SHA-1 or SHA-256(Default) with `-a` or `--algorithm`:

```powershell
python Hasher.py -a 'sha1 or sha256' "test file1.txt"
```

- Hash every file in a folder, including its subfolders:

- You can provide multiple files or folders:

- Show the help message:

```powershell
python Hasher.py --help
python Hasher.py -?
```

## Output and errors

For each successfully read file, the program prints its hash followed by the file path:

```text
<hash>  <file-path>
```

Missing or unreadable files produce an error message. The program continues with the remaining files and exits with status code `1` if any error occurred.

## Notes

A hash is a fingerprint of a file's contents, not encryption. Unchanged files produce the same hash on repeated runs; changing the contents changes the hash. SHA-256 is recommended for general integrity checks. SHA-1 is available for compatibility with older systems.

## Warning
Scanning or attacking systems you do not own or have written permission to test is illegal, and this tool only monitors your own test folder.
