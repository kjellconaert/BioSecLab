# Benchmarks and Performance Baseline

- **Date:** 2026-12-22
- **Baseline file:** `docs/benchmarks/baseline-2026-12-22.json`
- **Previous baseline:** `docs/benchmarks/baseline-2026-12-21.json` (Linux, before the bytes-based FASTQ parser)
- **Reproduce:** `uv run python scripts/benchmark_sentinel.py --output /tmp/benchmark.json`

## Method

The benchmark uses only locally generated synthetic FASTQ data (143-byte records:
`@SYNTH00000001`, a 60-base `ACGT` repeat, `+`, and 60 `I` quality characters).
Sizes are approximately 1 MiB (small), 8 MiB (medium), and 64 MiB (large). No
external tools are allow-listed, so the run measures BioSecLab's own code plus the
default no-tool `file`/`gzip` path behavior. It was a single run per dataset using
`time.perf_counter`; peak memory is the process peak working set on Windows
(`GetProcessMemoryInfo`) or the process maximum RSS on POSIX
(`resource.getrusage(RUSAGE_SELF).ru_maxrss`), including Python startup.

## Hardware and software context

| Item | Value |
|---|---|
| Platform | Windows 11 (build 26300), AMD64 |
| Processor | Intel64 Family 6 Model 165 Stepping 2 (12 logical CPUs reported) |
| Total memory | 31.84 GiB |
| Python | 3.13.16 (CPython) |
| OpenSSL (runtime) | OpenSSL 3.5.9 |
| Storage | local filesystem under the system temp directory |
| Build / CPU profile | physical CPU model not exposed by this environment; no CPU pinning, warm-up runs, or repeated trials were used |

## Results (current baseline, 2026-12-22)

| Dataset | Records | Actual size | SHA-256 only | Intake (copy + hash) | `parse_fastq` | Full Sentinel analysis | Peak memory | Peak delta |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| small | 8,192 | 1.2 MB | 0.0163 s (67 MiB/s) | 0.0524 s | 0.0493 s | 0.1072 s (~10 MiB/s) | 79.9 MB | 3.3 MB |
| medium | 60,416 | 8.4 MB | 0.0509 s (157 MiB/s) | 0.0724 s | 0.3824 s | 0.4612 s (~17 MiB/s) | 80.8 MB | 0.8 MB |
| large | 483,328 | 67.2 MB | 0.2708 s (237 MiB/s) | 0.4252 s | 3.1097 s | 3.7616 s (~17 MiB/s) | 81.3 MB | 0.6 MB |

Exact values, SHA-256 digests, and all recorded fields are in
`docs/benchmarks/baseline-2026-12-22.json`. `report_result_state` was `WARNING`
for all three datasets because built-in format checks passed while optional
external tools were `NOT_RUN` (no tools allow-listed); that is expected and not
a benchmark failure.

## FASTQ parser optimization

The earlier baseline (2026-12-21) measured the pure-Python text-line FASTQ
parser at about 3.4-3.6 MiB/s. `parse_fastq` now reads bounded byte lines and
uses bytes operations (`min`, `max`, `sum`, `count`) instead of per-character
Python loops while keeping the same record rules, issue codes, issue ordering,
and metrics. On the same Windows host, the large dataset parse time went from
10.47 s to about 3.1-3.3 s (roughly 3.2-3.4x faster), and full Sentinel
analysis went from 10.70 s to about 3.4-3.8 s (+5.5 MiB/s to ~17-19 MiB/s).
The archive-based Linux baseline of 2026-12-21 is kept for history; it was
recorded on different hardware and is not a direct comparison.

## Bottleneck analysis

1. **Built-in FASTQ parsing still dominates Sentinel wall time** (about 83% of
   the 64 MiB analysis: 3.11 s of 3.76 s). Full analysis throughput is now about
   17-19 MiB/s on this host.
2. **Hashing and intake are a small part of the large run**: streaming SHA-256
   runs at roughly 67-237 MiB/s depending on size (OpenSSL-backed `hashlib`),
   and quarantine intake copy + hash takes 0.43 s for 67 MB. Intake overhead is
   dominated by filesystem I/O and SQLite writes for small files, not hashing.
3. **Identification and archive checks are negligible** (under 1 ms even at
   64 MiB) because they read bounded headers.
4. **Peak memory stays flat (~80 MB)** across sizes. Memory does not scale with
   file size because parsing streams records; the large run adds 0.6 MB over
   baseline. The ~80 MB baseline is CPython plus imported libraries.

## Rust decision

Per ADR-0009, Rust is considered only for a measured hot path. The measured hot
path is the pure-Python FASTQ record parser (now ~17 MiB/s full analysis). The
current default intake limit is 100 MiB, so a worst-case all-FASTQ file would
take roughly 6 seconds of parser time in-process. That is acceptable for a
local single-user assurance workbench that runs analysis synchronously or in a
background job, and no user-facing requirement currently demands
multi-hundred-MB/s FASTQ parsing. Therefore **no Rust component is introduced
in v0.1**.

Revisit this decision only with a measured requirement (for example, routine
multi-GB FASTQ analysis). First options would be an algorithmic optimization
or vectorized I/O in Python, then a profiled native extension with a safe
fallback parser. Peak memory does not indicate a memory-sensitive bottleneck
today.

## Concurrency and back-pressure

Bounded-concurrency and back-pressure behavior is verified in
`tests/test_security_hardening.py`:

- `JobManager(max_concurrency=1, max_queued=2)` runs at most one job at a time
  and rejects the fourth queued submission with `ConflictError` code
  `JOB_QUEUE_FULL`.
- Interrupted `RUNNING` jobs are recovered as `FAILED` with `JOB_INTERRUPTED`
  after restart.
- The API rejects oversized request bodies with HTTP 413
  `REQUEST_TOO_LARGE` when `BIOSECLAB_API_MAX_REQUEST_BYTES` is exceeded, and
  the queue limit is configured by `BIOSECLAB_JOB_MAX_QUEUED` (default 256).

These are bounded-concurrency tests, not throughput benchmarks for multiple
parallel Sentinel analyses. Adding parallel workers without measurements is not
justified for v0.1.

## Limits of this baseline

- Single run per dataset on one shared host; no confidence intervals, warm-up,
  cache control, or CPU pinning. Treat numbers as an order-of-magnitude baseline.
- The current baseline was recorded on Windows 11; the earlier baseline was
  recorded on Linux (Fedora, 8 logical CPUs, Python 3.13.18). Compare only
  same-host runs directly.
- Synthetic FASTQ only. FASTA, VCF, BAM, archive inspection, workflow import,
  Gate signing, and reporting are not benchmarked here.
- External validator tools were absent, so their runtime is not included.
- CPU model string is not available in this environment; rerun the script on
  the target hardware before making hardware-specific claims.
