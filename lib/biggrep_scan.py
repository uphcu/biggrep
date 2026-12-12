#!/usr/bin/env python3
r"""biggrep engine — constant-memory chunked streaming regex scanner.

Why this exists:
  GNU grep buffers whole lines in memory. On a 1.1 GB newline-free binary file
  (such as Windows pagefile.sys or a raw memory dump):
    grep -a -c 'NOMATCH' -> Peak RSS ~2,279,308 kB (~2x file size)
    biggrep (8 MB chunk) -> Peak RSS   ~18,140 kB (~118x reduction)

Regex semantics:
  - Compiles patterns with Python `re` in `re.MULTILINE` mode on raw bytes (`latin1`).
  - Supports literals, character classes, `{m,n}` quantifiers, `^` / `$`, `\A` / `\Z`,
    zero-width assertions (`\b`, lookarounds), and backreferences within the verification window.
  - Zero-length matches are excluded from output and counts (if only zero-length matches occur,
    exit code is 1), while non-empty alternatives at the same offset are preserved.
  - Every candidate start offset is re-verified inside a contextual slice
    `[abs_start - max_len, abs_start + 2 * max_len]` so chunk boundaries are never mistaken
    for start/end of input or truncate greedy quantifiers.
  - Matches exceeding `--max-len` (default 4096 bytes) are skipped with a stderr warning.

Exit codes (grep-compatible):
  0 = at least one match
  1 = no match
  2 = invalid CLI arguments or regex syntax error
  3 = cgroup isolation not active (fail-closed protection)
  4 = file I/O error
"""
import argparse
import os
import re
import sys

CHUNK = 8 * 1024 * 1024
OVERLAP = 4096
EXIT_MATCH, EXIT_NOMATCH, EXIT_USAGE, EXIT_NOISOLATE, EXIT_IO = 0, 1, 2, 3, 4


def die(msg: str, code: int) -> "None":
    print(f"biggrep: {msg}", file=sys.stderr)
    sys.exit(code)


def main() -> int:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("rest", nargs="*")
    ap.add_argument("-f", "--pattern-file")
    ap.add_argument("-m", "--max-matches", type=int, default=100)
    ap.add_argument("-b", "--max-bytes", type=int, default=4_000_000)
    ap.add_argument("--max-len", type=int, default=OVERLAP,
                    help="maximum match length (matches longer than this are skipped); equals chunk overlap")
    ap.add_argument("--chunk", type=int, default=CHUNK)
    ap.add_argument("--no-isolate", action="store_true",
                    help="bypass cgroup isolation check (not recommended on shared hosts)")
    ap.add_argument("--count-only", action="store_true")
    if len(sys.argv) == 1 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return EXIT_USAGE
    a = ap.parse_args()

    if a.pattern_file:
        if len(a.rest) < 1:
            die("target file required", EXIT_USAGE)
        if len(a.rest) > 1:
            die(f"unexpected extra arguments: {a.rest[1:]}", EXIT_USAGE)
        target = a.rest[0]
        pattern_src = None
    else:
        if len(a.rest) < 2:
            die("usage: biggrep <pattern> <file> | biggrep -f <patterns_file> <file>", EXIT_USAGE)
        if len(a.rest) > 2:
            die(f"unexpected extra arguments: {a.rest[2:]}", EXIT_USAGE)
        pattern_src, target = a.rest[0], a.rest[1]

    flags = re.MULTILINE
    try:
        if a.pattern_file:
            with open(a.pattern_file, encoding="latin1") as pf:
                pats = [ln for ln in pf.read().splitlines() if ln]
            if not pats:
                die(f"pattern file is empty: {a.pattern_file}", EXIT_USAGE)
            pat = re.compile(b"|".join(p.encode("latin1") for p in pats), flags)
        elif pattern_src:
            pat = re.compile(pattern_src.encode("latin1"), flags)
        else:
            die("pattern required", EXIT_USAGE)
    except re.error as e:
        die(f"invalid regex: {e}", EXIT_USAGE)
    except OSError as e:
        die(f"failed to read pattern file: {e}", EXIT_IO)

    try:
        f = open(target, "rb")
    except OSError as e:
        die(f"failed to open target: {e}", EXIT_IO)

    if not a.no_isolate and os.environ.get("BIGGREP_ISOLATED") != "1":
        f.close()
        die("refusing to run without cgroup isolation — invoke via ./biggrep wrapper or pass --no-isolate",
            EXIT_NOISOLATE)

    size = os.path.getsize(target)
    chunk, overlap = a.chunk, a.max_len

    def verify(abs_start: int, after_empty: bool = False) -> tuple[bytes, int] | None:
        """Re-verify candidate match start inside a full contextual window.

        Prevents chunk boundaries from synthesizing false `^` / `$` anchors or
        truncating greedy quantifiers.
        """
        ws = max(0, abs_start - overlap)
        we = min(size, abs_start + overlap + overlap)
        if we < ws:
            return None
        with open(target, "rb") as fv:
            fv.seek(ws)
            w = fv.read(we - ws)
        m2 = pat.match(w, abs_start - ws)
        if after_empty and m2 is not None and m2.start() == m2.end():
            candidates = pat.finditer(w, abs_start - ws)
            next(candidates)
            m2 = next(candidates, None)
            if m2 is not None and m2.start() != abs_start - ws:
                return None
        if not m2:
            return None
        if m2.start() == 0 and ws > 0:
            return None
        if m2.end() == len(w) and we < size:
            return None
        return m2.group(), m2.end() - m2.start()

    matches = 0
    emitted = 0
    pos = 0
    search_pos = 0
    empty_pos = None

    def finish(code: int) -> int:
        if a.count_only:
            print(matches)
        return code

    out = sys.stdout
    try:
        tail = b""
        while True:
            new = f.read(chunk)
            if not new and (pos or size):
                break
            buf = tail + new
            base = pos - len(tail)
            buf_end = pos + len(new)
            stable_end = buf_end if buf_end == size else buf_end - overlap
            pos_in_buf = max(0, search_pos - base)
            while pos_in_buf <= len(buf):
                m = pat.search(buf, pos_in_buf)
                if m is None:
                    break
                if base + m.start() == empty_pos and m.start() == m.end():
                    candidates = pat.finditer(buf, m.start())
                    next(candidates)
                    m = next(candidates, None)
                    if m is None:
                        break
                abs_start = base + m.start()
                if buf_end < size and abs_start >= stable_end:
                    break
                v = verify(abs_start, after_empty=(abs_start == empty_pos))
                if v is None:
                    pos_in_buf = m.start() + 1
                    continue
                g, glen = v
                search_pos = abs_start + glen
                empty_pos = abs_start if glen == 0 else None
                pos_in_buf = search_pos - base
                if glen == 0:
                    continue
                if glen > overlap:
                    print(f"biggrep: match exceeds {overlap} bytes — skipped (increase --max-len)",
                          file=sys.stderr)
                    continue
                matches += 1
                if not a.count_only:
                    s = g[:4096]
                    emitted += len(s) + 1
                    out.write(s.decode("latin1") + "\n")
                    if emitted >= a.max_bytes:
                        print(f"biggrep: output limit {a.max_bytes}B reached", file=sys.stderr)
                        f.close()
                        return finish(EXIT_MATCH)
                if matches >= a.max_matches:
                    f.close()
                    return finish(EXIT_MATCH)
            pos += len(new)
            tail = buf[-overlap:] if overlap else b""
            if not new:
                break
    except OSError as e:
        print(f"biggrep: read error: {e}", file=sys.stderr)
        return EXIT_IO
    finally:
        try:
            f.close()
        except Exception:
            pass

    return finish(EXIT_MATCH if matches else EXIT_NOMATCH)


if __name__ == "__main__":
    sys.exit(main())
