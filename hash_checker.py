#!/usr/bin/env python3
"""Compute and verify file checksums."""

import argparse
import hashlib
import re
import sys
from pathlib import Path

ALGORITHMS = ("sha256", "sha1", "sha224", "sha384", "sha512", "md5", "blake2b", "sha3_256")
CHUNK_SIZE = 1024 * 1024

# When a hex digest's length matches several algorithms, the more common one wins.
LENGTH_TO_ALGORITHM = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}

HEX_RE = re.compile(r"[0-9a-fA-F]+")
# GNU style: "<hash>  name" or "<hash> *name" (binary mode marker)
GNU_LINE_RE = re.compile(r"^\\?(?P<hash>[0-9a-fA-F]+) [ *](?P<name>.+)$")
# BSD style: "SHA256 (name) = <hash>"
BSD_LINE_RE = re.compile(r"^(?P<algo>[A-Za-z0-9-]+) \((?P<name>.+)\) = (?P<hash>[0-9a-fA-F]+)$")
# BSD tags are the upper-cased algorithm name with '-' for '_', e.g. "SHA3-256" -> "sha3_256".
BSD_NAMES = {algorithm.upper().replace("_", "-"): algorithm for algorithm in ALGORITHMS}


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
        algorithm = BSD_NAMES.get(match["algo"].upper())
        if algorithm is None:  # e.g. "BLAKE2b-256" from b2sum -l 256 --tag: don't guess from the length
            raise ValueError(f"unsupported algorithm {match['algo']!r} in: {line!r}")
        return match["hash"].lower(), match["name"], algorithm
    match = GNU_LINE_RE.match(line)
    if match:
        name = match["name"]
        if line.startswith("\\"):  # GNU escapes backslashes, newlines and carriage returns in names
            name = re.sub(r"\\([\\nr])", lambda m: {"n": "\n", "r": "\r"}.get(m[1], "\\"), name)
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


def build_parser():
    parser = argparse.ArgumentParser(description="Compute and verify file checksums.")
    parser.add_argument("files", nargs="*", help="files to hash ('-' for stdin)")
    parser.add_argument("-a", "--algorithm", choices=ALGORITHMS,
                        help="hash algorithm (default: sha256, or guessed from the expected hash)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("-e", "--expect", metavar="HASH", help="verify a single file against this hash")
    mode.add_argument("-c", "--check", metavar="SUMS_FILE", help="verify every file listed in a checksum file")
    parser.add_argument("-q", "--quiet", action="store_true", help="with --check, only print problems")
    return parser


def print_error(name, error):
    """Report a file error on stderr, preferring the short OS message ("No such file or directory")."""
    print(f"error: {name}: {getattr(error, 'strerror', None) or error}", file=sys.stderr)


def run_hash(files, algorithm):
    status = 0
    for name in files:
        try:
            print(format_line(hash_file(name, algorithm), name))
        except OSError as error:
            print_error(name, error)
            status = 1
    return status


def run_expect(name, expected, algorithm):
    expected = normalize(expected)
    algorithm = algorithm or guess_algorithm(expected)
    if algorithm is None:
        print("error: cannot tell the algorithm from that hash; pass --algorithm", file=sys.stderr)
        return 2
    try:
        actual = hash_file(name, algorithm)
    except OSError as error:
        print_error(name, error)
        return 1
    if actual == expected:
        print(f"OK: {name} matches ({algorithm})")
        return 0
    print(f"MISMATCH: {name} ({algorithm})\n  expected {expected}\n  actual   {actual}")
    return 1


def run_check(sums_file, algorithm, quiet):
    try:
        if sums_file == "-":
            lines, base_dir = sys.stdin.read().splitlines(), "."
        else:
            lines = Path(sums_file).read_text(encoding="utf-8").splitlines()
            base_dir = Path(sums_file).parent
    except (OSError, UnicodeDecodeError) as error:
        print_error(sums_file, error)
        return 1

    problems = total = 0
    for name, result in check_entries(lines, base_dir, algorithm):
        total += 1
        if result != "OK":
            problems += 1
        if result != "OK" or not quiet:
            print(f"{name}: {result}")
    if total == 0:
        print(f"error: no checksum lines found in {sums_file}", file=sys.stderr)
        return 1
    if problems:
        print(f"WARNING: {problems} of {total} file(s) did not verify", file=sys.stderr)
        return 1
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.check:
        if args.files:
            parser.error("--check takes no extra file arguments")
        return run_check(args.check, args.algorithm, args.quiet)
    if args.expect:
        if len(args.files) != 1:
            parser.error("--expect needs exactly one file")
        return run_expect(args.files[0], args.expect, args.algorithm)
    return run_hash(args.files or ["-"], args.algorithm or "sha256")


if __name__ == "__main__":
    raise SystemExit(main())
