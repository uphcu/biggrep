#!/usr/bin/env python3
"""Reproducible peak-RSS benchmark comparing GNU grep -a vs biggrep on a newline-free file."""
from __future__ import annotations

import argparse
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIGGREP = ROOT / "biggrep"


def measure(cmd: list[str]) -> tuple[int, float, float]:
    t0 = time.perf_counter()
    before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elapsed = time.perf_counter() - t0
    # Use /usr/bin/time if available for exact per-process peak RSS; otherwise RUSAGE fallback
    return proc.returncode, elapsed, before


def measure_exact(cmd: list[str]) -> tuple[int, float, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["/usr/bin/time", "-f", "%M", *cmd],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    elapsed = time.perf_counter() - t0
    lines = [ln.strip() for ln in proc.stderr.splitlines() if ln.strip().isdigit()]
    peak_mb = int(lines[-1]) / 1024.0 if lines else 0.0
    return proc.returncode, elapsed, peak_mb


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--size-mb", type=int, default=64, help="synthetic newline-free file size in MB (default 64)")
    ap.add_argument("--no-isolate", action="store_true", help="pass --no-isolate to biggrep")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="biggrep-bench-") as td:
        blob = Path(td) / "newline_free.bin"
        chunk = b"X" * (1024 * 1024)
        with blob.open("wb") as fh:
            for _ in range(args.size_mb):
                fh.write(chunk)

        use_time = Path("/usr/bin/time").exists()
        runner = measure_exact if use_time else measure
        bg_cmd = [str(BIGGREP), "NOMATCH_SENTINEL", str(blob), "--count-only"]
        if args.no_isolate:
            bg_cmd.append("--no-isolate")
        grep_cmd = ["grep", "-a", "-c", "NOMATCH_SENTINEL", str(blob)]

        g_rc, g_sec, g_mb = runner(grep_cmd)
        b_rc, b_sec, b_mb = runner(bg_cmd)
        print(f"File: {args.size_mb} MB newline-free binary")
        print(f"  grep -a  : rc={g_rc}  time={g_sec:.2f}s  peak_rss={g_mb:.1f} MB")
        print(f"  biggrep  : rc={b_rc}  time={b_sec:.2f}s  peak_rss={b_mb:.1f} MB")
        if b_mb > 0 and g_mb > 0:
            print(f"  RSS ratio: {g_mb / b_mb:.1f}x lower with biggrep")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
