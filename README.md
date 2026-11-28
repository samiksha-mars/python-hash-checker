# Python Hash Checker

A command-line tool to compute and verify file checksums, e.g. to confirm a download wasn't corrupted.
Uses only the Python standard library.

## Features

- Supports SHA-256 (default), SHA-1, SHA-224, SHA-384, SHA-512, MD5, BLAKE2b, and SHA3-256
- Compute hashes for one or more files (or stdin)
- Verify a file against an expected hash pasted from a website (`--expect`), with the algorithm guessed from the hash length
- Check every entry in a checksum file (`--check SHA256SUMS`)
- Output and checksum files are compatible with `sha256sum` / `md5sum`
- Reads files in chunks, so large files use little memory

## Usage

```bash
# SHA-256 of one or more files (same output format as sha256sum)
python3 hash_checker.py ubuntu.iso notes.txt

# Another algorithm, or hash from stdin
python3 hash_checker.py -a md5 photo.jpg
echo -n "hello" | python3 hash_checker.py -a sha1

# Verify a download against the hash published on its website
python3 hash_checker.py ubuntu.iso --expect 9bc6028a...e8f2
# OK: ubuntu.iso matches (sha256)

# Verify every file listed in a checksum file
python3 hash_checker.py --check SHA256SUMS
# ubuntu.iso: OK
# notes.txt: FAILED
# WARNING: 1 of 2 file(s) did not verify

# Create a checksum file, then verify it later (only problems are printed)
python3 hash_checker.py *.tar.gz > SHA256SUMS
python3 hash_checker.py --check SHA256SUMS --quiet
```

With `--expect`, the algorithm is guessed from the hash length (32 hex characters = MD5,
40 = SHA-1, 56 = SHA-224, 64 = SHA-256, 96 = SHA-384, 128 = SHA-512). Use `--algorithm` for SHA3-256 or BLAKE2b, whose lengths
match SHA-256 and SHA-512. Spaces and upper/lower case in the pasted hash don't matter.

### Checksum files

Both common formats are understood, and blank lines and `#` comment lines are skipped.
GNU style, as written by `sha256sum`:

```
5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  a.txt
```

BSD style, as written by `md5sum --tag` and macOS `md5`/`shasum`:

```
MD5 (a.txt) = b1946ac92492d2347c6235b4d2611184
```

Paths in a checksum file are resolved relative to the folder the checksum file is in, so
`--check downloads/SHA256SUMS` works from anywhere.

| Status | Meaning |
|--------|---------|
| `OK` | Hash matches |
| `FAILED` | File exists but its hash is different |
| `MISSING` | File cannot be read |
| `BAD LINE` | Line is not a checksum, or its algorithm can't be determined |

## Exit codes

`0` everything verified, `1` a mismatch, missing file, or unreadable input, `2` bad arguments.

## Tests

```bash
python3 -m unittest
```
