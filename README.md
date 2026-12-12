# biggrep

A **constant-memory, fail-closed cgroup-isolated regex scanner** for multi-gigabyte newline-free binary files, pagefiles, and raw memory dumps.

## The Problem

Standard GNU `grep` buffers entire lines in memory. On a binary image with no `\n` bytes (such as Windows `pagefile.sys` or a raw RAM dump), `grep -a` attempts to buffer the entire file as a single line — causing sudden OOM kills on servers and CI runners.

**Real-world measurement (1.1 GB newline-free binary image):**

| Tool | Peak RSS | Behavior |
| --- | --- | --- |
| `grep -a -c 'NOMATCH'` | **2,279 MB** (~2× file size) | Triggers OOM killer on constrained hosts |
| `biggrep` (8 MB chunk) | **17.7 MB** (~118× lower) | Constant memory regardless of file size |

## How It Works

1. **Fail-closed cgroup v2 isolation (`./biggrep`):** Wraps execution in `systemd-run --scope -p MemoryMax=4G -p MemorySwapMax=0 -p OOMPolicy=kill`. If isolation cannot be established, `biggrep` refuses to execute (exit `3`) rather than risking a host-wide OOM, unless explicitly bypassed via `--no-isolate`.
2. **Contextual boundary verification (`lib/biggrep_scan.py`):** Streaming regex scanners naively split across chunks suffer from missed boundary matches, fake `^`/`$` anchors at chunk edges, and truncated greedy quantifiers (`A{1,8}`). `biggrep` maintains an overlap tail and re-verifies every candidate offset in a `[abs_start - max_len, abs_start + 2 * max_len]` window from disk, guaranteeing exact parity with full-buffer `re.finditer` for all matches up to `--max-len` (default 4096 B).
3. **Differential fuzz-verified:** Tested with **69 boundary/contract regression checks** plus **297 randomized differential fuzz cases** against full-buffer `re.finditer`.

## Usage

```bash
# Scan a large raw image (enforces cgroup memory cap)
./biggrep 'FLAG\{[^}]+\}' /path/to/pagefile.sys -m 50

# Scan with a pattern file and count only
./biggrep -f patterns.txt /path/to/memdump.raw --count-only

# Explicit unisolated execution (e.g., containers without systemd)
./biggrep 'SECRET_[0-9]+' dump.bin --no-isolate
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | At least one match found |
| `1` | No match found |
| `2` | Invalid arguments or regex syntax error |
| `3` | cgroup isolation unavailable (fail-closed) |
| `4` | File I/O error |

## Testing & Benchmark

```bash
# Deterministic boundary & contract suite (69 checks)
python3 tests/test_biggrep.py --no-isolate

# Differential fuzz suite (297 combinations vs full-buffer re.finditer)
python3 tests/fuzz_biggrep.py --no-isolate

# Reproduce peak RSS difference locally (e.g., 64 MB newline-free file)
python3 scripts/bench_rss.py --size-mb 64 --no-isolate
```

## License

MIT
