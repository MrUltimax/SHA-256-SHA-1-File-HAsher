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

SHA-256 is the default:

```powershell
python Hasher.py "test file1.txt"
```

Choose SHA-1 with `-a` or `--algorithm`:

```powershell
python Hasher.py -a sha1 "test file1.txt"
```

Hash every file in a folder, including its subfolders:

```powershell
python Hasher.py test_folder
```

You can provide multiple files or folders:

```powershell
python Hasher.py file1.txt file2.txt test_folder
```

Show the help message:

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