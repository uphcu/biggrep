#!/usr/bin/env python3
"""Differential fuzz suite comparing biggrep against full-buffer re.finditer.

Default matrix: 3 random lengths x 3 chunk sizes x 3 overlaps x 11 regex patterns = 297 combinations.
"""
import argparse
import random
import re
import subprocess
import sys
import tempfile
from itertools import product
from pathlib import Path

BIGGREP = Path(__file__).resolve().parents[1] / "biggrep"
CHUNKS = (1024, 4096, 32768)
OVERLAPS = (16, 64, 512)
PATTERNS = ("AAA", "A{1,5}", "A+", "^A", "A$", "AZ", "Z{3,10}",
            "A*", "X?", "(?=A)", "(?=A)|A")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--seed", type=int, default=20261114)
    ap.add_argument("--no-isolate", action="store_true",
                    help="pass --no-isolate (for container CI without systemd)")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    lengths = (1024, rng.randint(1025, 204799), 204800)
    extra = ["--no-isolate"] if a.no_isolate else []
    checks = 0
    with tempfile.TemporaryDirectory(prefix="biggrep-fuzz-") as td:
        target = Path(td) / "input.bin"
        for length in lengths:
            data = bytes(rng.choices(b"AZ\n", k=length))
            target.write_bytes(data)
            for chunk, overlap, pattern in product(CHUNKS, OVERLAPS, PATTERNS):
                matches = [m for m in re.finditer(pattern.encode(), data, re.MULTILINE)
                           if m.start() != m.end()]
                expected = b"".join(m.group() + b"\n" for m in matches)
                result = subprocess.run(
                    [str(BIGGREP), pattern, str(target), "--chunk", str(chunk),
                     "--max-len", str(overlap), "-m", str(len(data) + 1),
                     "-b", str(2 * len(data) + 1), *extra],
                    capture_output=True,
                )
                checks += 1
                try:
                    assert result.returncode == (0 if matches else 1), result.returncode
                    assert result.stdout == expected, "output mismatch"
                    assert not result.stderr, result.stderr
                except AssertionError as e:
                    print(f"FAIL: seed={a.seed} length={length} chunk={chunk} overlap={overlap} pattern={pattern!r}")
                    print(f"reason={e!s}; rc={result.returncode}; stderr={result.stderr!r}")
                    return 1
    print(f"Fuzz checks: {checks} / Failures: 0 (seed={a.seed}, lengths={','.join(map(str, lengths))})")
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
