#!/usr/bin/env python3
"""Benchmark hashing, intake, and BioFile Sentinel analysis on synthetic FASTQ data.

This script uses only synthetic data generated locally. It records wall time and peak
process memory for small, medium, and large datasets and writes a JSON baseline.

Usage:
    uv run python scripts/benchmark_sentinel.py --output docs/benchmarks/baseline.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import ssl
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import SecretRedactor
from bioseclab.execution import LocalSubprocessBackend
from bioseclab.modules.sentinel import ArtifactIntakeService, ArtifactStore, SentinelService
from bioseclab.modules.sentinel.identify import identify_path
from bioseclab.modules.sentinel.parsers import parse_fastq
from bioseclab.persistence.database import create_db_engine, create_session_factory
from bioseclab.persistence.migrations import run_migrations

DATASET_SIZES = {
    "small": 1 * 1024 * 1024,
    "medium": 8 * 1024 * 1024,
    "large": 64 * 1024 * 1024,
}
RECORD_TEMPLATE = b"@SYNTH%08d\n" + b"ACGT" * 15 + b"\n+\n" + b"I" * 60 + b"\n"
CHUNK_RECORDS = 1024


def _peak_rss_mb() -> float:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class _ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        kernel32 = ctypes.WinDLL("kernel32")
        psapi = ctypes.WinDLL("psapi")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE  # type: ignore[attr-defined]
        psapi.GetProcessMemoryInfo.argtypes = [  # type: ignore[attr-defined]
            wintypes.HANDLE,
            ctypes.POINTER(_ProcessMemoryCounters),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL  # type: ignore[attr-defined]
        process = kernel32.GetCurrentProcess()  # type: ignore[attr-defined]
        if psapi.GetProcessMemoryInfo(  # type: ignore[attr-defined]
            process, ctypes.byref(counters), counters.cb
        ):
            return float(counters.PeakWorkingSetSize) / (1024.0 * 1024.0)
        return 0.0
    import resource

    return float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) / 1024.0


def _total_memory_bytes() -> int:
    if os.name == "nt":
        import ctypes

        class _MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = _MemoryStatusEx()
        status.dwLength = ctypes.sizeof(status)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):  # type: ignore[attr-defined]
            return int(status.ullTotalPhys)
        return 0
    return int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"))


def _hardware_context() -> dict[str, Any]:
    uname = platform.uname()
    total_bytes = _total_memory_bytes()
    return {
        "platform": platform.platform(),
        "system": uname.system,
        "release": uname.release,
        "machine": uname.machine,
        "processor": platform.processor() or uname.processor or "unknown",
        "logical_cpu_count": os.cpu_count(),
        "total_memory_gib": round(total_bytes / (1024**3), 2),
        "python_version": sys.version.split()[0],
        "openssl_version": ssl.OPENSSL_VERSION,
    }


def _write_synthetic_fastq(path: Path, target_bytes: int) -> tuple[int, int]:
    records = 0
    written = 0
    with path.open("wb") as handle:
        while written < target_bytes:
            block = bytearray()
            for _ in range(CHUNK_RECORDS):
                records += 1
                block.extend(RECORD_TEMPLATE % records)
            handle.write(block)
            written += len(block)
    return records, written


def _hash_only(path: Path) -> tuple[str, float]:
    digest = hashlib.sha256()
    started = time.perf_counter()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest(), time.perf_counter() - started


def run_benchmark(sizes: dict[str, int]) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="bioseclab-bench-") as raw_temp:
        temp = Path(raw_temp)
        settings = Settings(
            _env_file=None,
            environment="test",
            database_url=f"sqlite:///{temp / 'bench.sqlite3'}",
            data_dir=temp / "data",
            auto_migrate=True,
            job_poll_interval_seconds=0.01,
            execution_allowed_executables="",
        )
        settings.ensure_data_dir()
        run_migrations(settings.database_url)
        engine = create_db_engine(settings.database_url)
        session_factory = create_session_factory(engine)
        redactor = SecretRedactor()
        audit = AuditService(session_factory, redactor=redactor)
        store = ArtifactStore(settings.artifact_store_dir)
        backend = LocalSubprocessBackend(
            [],
            workspace_root=temp / "execution-workspaces",
            redactor=redactor,
        )
        intake = ArtifactIntakeService(
            session_factory,
            store=store,
            audit=audit,
            settings=settings,
            redactor=redactor,
        )
        sentinel = SentinelService(
            session_factory,
            store=store,
            audit=audit,
            backend=backend,
            settings=settings,
            redactor=redactor,
        )
        for label, target_bytes in sizes.items():
            dataset_path = temp / f"synthetic-{label}.fastq"
            records, size_bytes = _write_synthetic_fastq(dataset_path, target_bytes)

            peak_before = _peak_rss_mb()
            sha256, hash_seconds = _hash_only(dataset_path)
            peak_after_hash = _peak_rss_mb()

            intake_started = time.perf_counter()
            artifact = intake.intake_file(dataset_path, source="synthetic-benchmark")
            intake_seconds = time.perf_counter() - intake_started
            peak_after_intake = _peak_rss_mb()

            identify_started = time.perf_counter()
            identification = identify_path(dataset_path)
            identify_seconds = time.perf_counter() - identify_started

            parse_started = time.perf_counter()
            parse_result = parse_fastq(dataset_path, settings)
            parse_seconds = time.perf_counter() - parse_started
            peak_after_parse = _peak_rss_mb()

            analysis_started = time.perf_counter()
            run = sentinel.run_analysis(artifact.artifact_id)
            analysis_seconds = time.perf_counter() - analysis_started
            report = sentinel.get_report(run.analysis_run_id)
            peak_after_analysis = _peak_rss_mb()

            results.append(
                {
                    "dataset": label,
                    "target_bytes": target_bytes,
                    "actual_bytes": size_bytes,
                    "records": records,
                    "sha256": sha256,
                    "intake_deduplicated": artifact.sha256 == sha256,
                    "hash_only_seconds": round(hash_seconds, 4),
                    "hash_only_mib_per_second": round(size_bytes / (1024 * 1024) / hash_seconds, 2),
                    "intake_ingest_seconds": round(intake_seconds, 4),
                    "identify_seconds": round(identify_seconds, 6),
                    "parse_fastq_seconds": round(parse_seconds, 4),
                    "sentinel_analysis_seconds": round(analysis_seconds, 4),
                    "sentinel_analysis_mib_per_second": round(
                        size_bytes / (1024 * 1024) / analysis_seconds, 2
                    ),
                    "report_result_state": report.result_state.value,
                    "detected_format": identification.detected_format,
                    "parse_status": parse_result.status.value,
                    "peak_rss_mb": round(
                        max(
                            peak_before,
                            peak_after_hash,
                            peak_after_intake,
                            peak_after_parse,
                            peak_after_analysis,
                        ),
                        1,
                    ),
                    "peak_rss_delta_mb": round(peak_after_analysis - peak_before, 1),
                }
            )
        engine.dispose()
    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(UTC).isoformat(),
        "description": (
            "Synthetic FASTQ benchmark for SHA-256 hashing, quarantine intake, built-in "
            "identification, built-in FASTQ parsing, and full Sentinel analysis with no "
            "external tools allow-listed."
        ),
        "hardware": _hardware_context(),
        "method": {
            "hash_only": "streaming hashlib.sha256 over 1 MiB chunks",
            "intake_ingest": "ArtifactStore.ingest copy + hash into quarantine",
            "sentinel_analysis": "SentinelService.run_analysis (working copy, identification, "
            "archive check, built-in parser, parser comparison, persistence)",
            "timing": "single run per dataset using time.perf_counter; process peak RSS via "
            "resource.getrusage(RUSAGE_SELF).ru_maxrss",
            "record_template_bytes": len(RECORD_TEMPLATE % 1),
        },
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None, help="Write JSON results here.")
    args = parser.parse_args()
    report = run_benchmark(DATASET_SIZES)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
        print(f"Wrote benchmark baseline to {args.output}")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
