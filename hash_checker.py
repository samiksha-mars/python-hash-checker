#!/usr/bin/env python3
"""Compute and verify file checksums."""

import hashlib
import re
import sys
from pathlib import Path

ALGORITHMS = ("sha256", "sha1", "sha512", "md5", "blake2b", "sha3_256")
CHUNK_SIZE = 1024 * 1024

# When a hex digest's length matches several algorithms, the more common one wins.
LENGTH_TO_ALGORITHM = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}

HEX_RE = re.compile(r"[0-9a-fA-F]+")
# GNU style: "<hash>  name" or "<hash> *name" (binary mode marker)
GNU_LINE_RE = re.compile(r"^\\?(?P<hash>[0-9a-fA-F]+) [ *](?P<name>.+)$")
# BSD style: "SHA256 (name) = <hash>"
BSD_LINE_RE = re.compile(r"^(?P<algo>[A-Za-z0-9-]+) \((?P<name>.+)\) = (?P<hash>[0-9a-fA-F]+)$")
BSD_NAMES = {"SHA256": "sha256", "SHA1": "sha1", "SHA512": "sha512", "MD5": "md5",
             "BLAKE2B": "blake2b", "SHA3-256": "sha3_256"}


def hash_stream(stream, algorithm="sha256", chunk_size=CHUNK_SIZE):
    """Return the hex digest of a binary stream, read in chunks."""
    digest = hashlib.new(algorithm)
    while chunk := stream.read(chunk_size):
        digest.update(chunk)
    return digest.hexdigest()


def hash_file(path, algorithm="sha256"):
    """Return the hex digest of a file; '-' means stdin."""
    if str(path) == "-":
        return hash_stream(sys.stdin.buffer, algorithm)
    with open(path, "rb") as handle:
        return hash_stream(handle, algorithm)


def normalize(expected):
    """Strip whitespace and lowercase a pasted hash."""
    return "".join(expected.split()).lower()


def guess_algorithm(expected):
    """Guess the algorithm from a hex digest's length, or None if it doesn't look like one."""
    expected = normalize(expected)
    if not HEX_RE.fullmatch(expected):
        return None
    return LENGTH_TO_ALGORITHM.get(len(expected))


def parse_checksum_line(line):
    """Parse a checksum file line into (hash, name, algorithm or None).

    Returns None for blank lines and comments; raises ValueError for anything else unparseable.
    """
    line = line.rstrip("\r\n")
    if not line.strip() or line.lstrip().startswith("#"):
        return None
    match = BSD_LINE_RE.match(line)
    if match:
        return match["hash"].lower(), match["name"], BSD_NAMES.get(match["algo"].upper())
    match = GNU_LINE_RE.match(line)
    if match:
        name = match["name"]
        if line.startswith("\\"):  # GNU escapes names containing newlines or backslashes
            name = name.replace("\\n", "\n").replace("\\\\", "\\")
        return match["hash"].lower(), name, None
    raise ValueError(f"not a checksum line: {line!r}")


def format_line(digest, name):
    """Format one line in sha256sum style."""
    return f"{digest}  {name}"


def check_entries(lines, base_dir=".", algorithm=None):
    """Verify checksum-file lines. Yields (name, status) where status is OK, FAILED, MISSING, or BAD LINE.

    File names are resolved relative to ``base_dir``. The algorithm comes from the line (BSD style),
    then the ``algorithm`` argument, then the hash length.
    """
    for line in lines:
        try:
            parsed = parse_checksum_line(line)
        except ValueError:
            yield line.strip(), "BAD LINE"
            continue
        if parsed is None:
            continue
        expected, name, line_algorithm = parsed
        algo = line_algorithm or algorithm or guess_algorithm(expected)
        if algo is None:
            yield name, "BAD LINE"
            continue
        try:
            actual = hash_file(Path(base_dir) / name, algo)
        except OSError:
            yield name, "MISSING"
            continue
        yield name, "OK" if actual == expected else "FAILED"
