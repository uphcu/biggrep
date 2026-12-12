#!/usr/bin/env python3
"""Regression test suite for biggrep (69 deterministic boundary & contract checks).

Verifies exact match parity against full-buffer `re.finditer` across chunk boundaries,
anchors (`^`, `$`), greedy quantifiers, overlapping repetitions, zero-width matches,
pattern files (`-f`), `--count-only`, `--max-len`, and fail-closed exit codes (0..4).

Run:
    python3 tests/test_biggrep.py [--chunk N] [--no-isolate]
"""
import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIGGREP = ROOT / "biggrep"
ENGINE = ROOT / "lib" / "biggrep_scan.py"
PAT = r"FLAG\{[^}]*\}"

EXTRA_ARGS: list[str] = []


def run(args, **kw):
    return subprocess.run([str(BIGGREP)] + args + EXTRA_ARGS, capture_output=True, text=True, **kw)


def build(path, offsets):
    data = bytearray(b"A" * (max(offsets) + 4096))
    for i, off in enumerate(offsets):
        tok = f"FLAG{{B{i}}}".encode()
        data[off:off + len(tok)] = tok
    Path(path).write_bytes(bytes(data))


def reference(path):
    raw = Path(path).read_bytes()
    return [m.group().decode("latin1") for m in re.finditer(PAT.encode(), raw, re.MULTILINE)]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chunk", type=int, default=8 * 1024 * 1024)
    ap.add_argument("--no-isolate", action="store_true",
                    help="pass --no-isolate to biggrep (for container CI without systemd)")
    a = ap.parse_args()
    global EXTRA_ARGS
    CH, OV = a.chunk, 4096
    EXTRA_ARGS = ["--chunk", str(CH)] + (["--no-isolate"] if a.no_isolate else [])
    fails, checks = [], 0
    tmp = Path(tempfile.mkdtemp(prefix="biggrep-test-"))
    try:
        # 1) Boundary offset matrix (single token across chunk/overlap transitions)
        offsets = [0, 1, 100, CH - OV - 1, CH - OV, CH - OV + 1, CH - 100, CH - 5, CH - 1,
                   CH, CH + 1, CH + 50, CH + OV - 1, CH + OV, CH + OV + 1,
                   2 * CH - 1, 2 * CH, 2 * CH + 3]
        for off in offsets:
            f = tmp / f"m_{off}.bin"
            build(f, [off])
            r = run([PAT, str(f), "-m", "5"])
            checks += 1
            if not (r.returncode == 0 and "FLAG{B0}" in r.stdout):
                fails.append(f"boundary off={off}: rc={r.returncode} out={r.stdout.strip()[:40]!r} err={r.stderr.strip()[:60]!r}")

        # 2) Multi-token parity against full-buffer reference
        multi = [5, CH - OV, CH - 1, CH, CH + 1, CH + OV, 2 * CH - 2, 2 * CH + 10]
        f = tmp / "multi.bin"
        build(f, multi)
        ref = reference(f)
        r = run([PAT, str(f), "-m", "1000"])
        got = [ln for ln in r.stdout.splitlines() if ln]
        checks += 1
        if ref != got:
            fails.append(f"multi-token mismatch: ref={len(ref)} got={len(got)}")

        # 3) -f pattern file mode
        pf = tmp / "pats.txt"
        pf.write_text(PAT + "\n")
        r = run(["-f", str(pf), str(f), "-m", "1000"])
        checks += 1
        if r.returncode != 0 or [ln for ln in r.stdout.splitlines() if ln] != ref:
            fails.append(f"-f mode failed: rc={r.returncode} err={r.stderr.strip()[:60]!r}")

        # 3b) Anchors & greedy quantifiers across chunk boundaries
        anchor_cases = [
            ("TOKEN$", b"TOKEN" + b"Z" * (CH - 5) + b"TOKEN"),
            ("^TOKEN", b"TOKEN" + b"Z" * CH + b"TOKEN"),
            ("A{1,8}", b"Z" * 10 + b"A" * 8 + b"Z" * CH + b"A" * 4),
            ("TOKEN", b"Z" * (CH - 3) + b"TOKEN" + b"Z" * 100),
        ]
        for pat, body in anchor_cases:
            f2 = tmp / f"anchor_{abs(hash(pat))}.bin"
            f2.write_bytes(body)
            want = [m.group().decode("latin1") for m in re.finditer(pat.encode(), body, re.MULTILINE)]
            r = run([pat, str(f2), "-m", "1000"])
            got2 = [ln for ln in r.stdout.splitlines() if ln]
            checks += 1
            if want != got2:
                fails.append(f"anchor/greedy {pat!r}: want={want} got={got2} rc={r.returncode}")

        # 3c) Overlapping runs starting inside overlap boundary
        body = b"Z" * (CH - OV - 4) + b"A" * 32 + b"Z" * (OV + 32)
        f3 = tmp / "overlap.bin"
        f3.write_bytes(body)
        for pat in ("AAA", "A{1,5}"):
            want = [m.group().decode("latin1") for m in re.finditer(pat.encode(), body, re.MULTILINE)]
            r = run([pat, str(f3), "-m", "1000"])
            got3 = r.stdout.splitlines()
            checks += 1
            if r.returncode != 0 or want != got3:
                fails.append(f"overlap {pat!r}: want={want} got={got3} rc={r.returncode}")

        # 3d) Verified greedy end & earlier-alternative ordering
        for pat, body in [
            ("A{1,5}", b"Z" * (CH - 2) + b"A" * 12 + b"Z"),
            ("ABC|B", b"Z" * (CH - 2) + b"ABC" + b"Z"),
        ]:
            f4 = tmp / "pending.bin"
            f4.write_bytes(body)
            want = [m.group().decode("latin1") for m in re.finditer(pat.encode(), body, re.MULTILINE)]
            r = run([pat, str(f4), "-m", "1000"])
            checks += 1
            if r.returncode != 0 or r.stdout.splitlines() != want:
                fails.append(f"ordering {pat!r}: want={want} got={r.stdout.splitlines()} rc={r.returncode}")

        for pat in ("AAA", "A{1,5}"):
            want = [m.group().decode("latin1") for m in re.finditer(pat.encode(), f3.read_bytes(), re.MULTILINE)]
            for limit in (3, 1000):
                r = run([pat, str(f3), "--count-only", "-m", str(limit)])
                checks += 1
                if r.returncode != 0 or r.stdout.strip() != str(min(limit, len(want))):
                    fails.append(f"count-only/-m {pat!r} limit={limit}: rc={r.returncode} out={r.stdout!r}")
            r = run([pat, str(f3), "-m", "3"])
            checks += 1
            if r.returncode != 0 or r.stdout.splitlines() != want[:3]:
                fails.append(f"-m {pat!r}: want={want[:3]} out={r.stdout!r} rc={r.returncode}")

        # 4) No match -> exit 1
        r = run(["NOMATCH_ZZZ", str(f)])
        checks += 1
        if r.returncode != 1:
            fails.append(f"expected exit 1 on no match, got {r.returncode}")

        # 5) Invalid regex -> exit 2
        r = run(["FLAG{[unclosed", str(f)])
        checks += 1
        if r.returncode != 2:
            fails.append(f"expected exit 2 on bad regex, got {r.returncode}")

        # 6) Direct unisolated engine call -> fail-closed exit 3
        r = subprocess.run([sys.executable, str(ENGINE), PAT, str(f)], capture_output=True, text=True)
        checks += 1
        if r.returncode != 3:
            fails.append(f"expected exit 3 without isolation, got {r.returncode}")

        # 7) --count-only parity
        r = run([PAT, str(f), "--count-only", "-m", "1000"])
        checks += 1
        if r.returncode != 0 or r.stdout.strip() != str(len(ref)):
            fails.append(f"count-only mismatch: expected {len(ref)}, got {r.stdout.strip()!r}")

        # 8) Match > --max-len skipped with warning; later match preserved
        oversized = tmp / "oversized.bin"
        oversized.write_bytes(b"A" * 20 + b"B")
        r = run(["A{17,20}|A{1,5}|B", str(oversized), "--max-len", "16"])
        checks += 1
        if r.returncode != 0 or r.stdout != "B\n" or "exceeds 16 bytes" not in r.stderr:
            fails.append(f"max-len skip/warn failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        # 9) Missing file -> exit 4
        r = run([PAT, str(tmp / "missing.bin")])
        checks += 1
        if r.returncode != 4:
            fails.append(f"expected exit 4 on missing file, got {r.returncode}")

        # 10) Zero-length matches skipped while non-empty alternatives at same offset survive
        for pat, body in [
            ("(?=A)|A", b"Z" * (CH - 1) + b"A\nAA"),
            ("A*", b"AZA"),
            ("^|A", b"A\nAZA"),
            ("(?=A)|A{1,5}", b"Z" * (CH - 2) + b"A" * 12 + b"Z"),
            ("$", b""),
        ]:
            empty_case = tmp / "empty-match.bin"
            empty_case.write_bytes(body)
            want = "".join(m.group().decode("latin1") + "\n"
                           for m in re.finditer(pat.encode(), body, re.MULTILINE)
                           if m.start() != m.end())
            r = run([pat, str(empty_case), "-m", "1000"])
            checks += 1
            if r.returncode != (0 if want else 1) or r.stdout != want:
                fails.append(f"empty match {pat!r}: want={want!r} got={r.stdout!r} rc={r.returncode}")

        # 11) Zero-length output/count/exit-code contract
        for pat, body, want in [
            ("A*", b"ZZZZZ\n", []),
            ("A*", b"AZAZAZ", ["A", "A", "A"]),
            ("X?", b"AZAZAZ", []),
            ("(?=A)", b"AAAZ", []),
            ("A*", b"AAAZ", ["AAA"]),
            (PAT, b"FLAG{abc}FLAG{de}", ["FLAG{abc}", "FLAG{de}"]),
        ]:
            zero_case = tmp / "zero-width.bin"
            zero_case.write_bytes(body)
            expected_rc = 0 if want else 1
            for limit in (1, 100):
                for count_only in (False, True):
                    args = [pat, str(zero_case), "-m", str(limit)]
                    if count_only:
                        args.append("--count-only")
                    r = run(args)
                    expected = (str(min(limit, len(want))) + "\n" if count_only
                                else "".join(s + "\n" for s in want[:limit]))
                    checks += 1
                    if r.returncode != expected_rc or r.stdout != expected or r.stderr:
                        fails.append(f"zero-width contract {pat!r}: want={expected!r} got={r.stdout!r} rc={r.returncode}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"Checks: {checks} / Failures: {len(fails)} (chunk={CH}, overlap={OV})")
    for x in fails:
        print("  FAIL:", x)
    print("PASS" if not fails else "FAIL")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
