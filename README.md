# Python Hash Checker

A command-line tool to compute and verify file checksums, e.g. to confirm a download wasn't corrupted.
Uses only the Python standard library.

## Features

- Supports SHA-256 (default), SHA-1, SHA-512, MD5, BLAKE2b, and SHA3-256
- Compute hashes for one or more files (or stdin)
- Verify a file against an expected hash pasted from a website (`--expect`), with the algorithm guessed from the hash length
- Check every entry in a checksum file (`--check SHA256SUMS`)
- Output and checksum files are compatible with `sha256sum` / `md5sum`
- Reads files in chunks, so large files use little memory
