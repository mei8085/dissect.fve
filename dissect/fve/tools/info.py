from __future__ import annotations

import argparse
import gzip
import sys
from pathlib import Path
from typing import BinaryIO

from dissect.fve.bde import BDE


def open_image(path: Path) -> BinaryIO:
    """Open a raw or gzip-compressed BitLocker image for reading."""
    fh = path.open("rb")
    magic = fh.read(2)
    fh.seek(0)

    if magic == b"\x1f\x8b":
        return gzip.GzipFile(fileobj=fh)  # type: ignore[return-value]
    return fh


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fve-info",
        description="Print a safe summary sequence of the BitLocker datum records in an image.",
    )
    parser.add_argument("input", type=Path, help="path to the raw or gzip-compressed BDE image")
    parser.add_argument(
        "--json",
        action="store_true",
        help="output the summary sequence as JSON instead of a human-readable report",
    )
    parser.add_argument(
        "--unknown-only",
        action="store_true",
        help="only include records with an unrecognized role or type",
    )
    args = parser.parse_args(argv)

    if not args.input.exists():
        print(f"Input file doesn't exist: {args.input}", file=sys.stderr)
        return 1

    try:
        with open_image(args.input) as fh:
            bde = BDE(fh)
            sequence = bde.summary_sequence()
    except Exception as exc:  # The CLI must report any parse failure cleanly.
        print(f"Failed to parse BDE information from {args.input}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if args.unknown_only:
        sequence = sequence.filter(known=False)

    if args.json:
        print(sequence.to_json())
    else:
        print(sequence.render())

    return 0


if __name__ == "__main__":
    sys.exit(main())
