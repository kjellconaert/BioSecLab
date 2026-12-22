"""Bounded built-in structural and semantic checks for FASTQ, FASTA, VCF, and BGZF BAM."""

from __future__ import annotations

import bz2
import contextlib
import gzip
import lzma
import re
import struct
import zlib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bioseclab.config import Settings
from bioseclab.domain import FindingCategory, ResultState, Severity
from bioseclab.modules.sentinel.models import FindingDraft

_IUPAC_RE = re.compile(r"^[ACGTUNRYSWKMBDHVacgtunryswkmbdhv.*-]+$")
_IUPAC_BYTES_RE = re.compile(rb"^[ACGTUNRYSWKMBDHVacgtunryswkmbdhv.*-]+$")
_VCF_ID_RE = re.compile(r"^[A-Za-z0-9_.:;-]+$")
_VCF_FILTER_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_VCF_FORMAT_KEY_RE = re.compile(r"^[A-Za-z0-9_]+$")
_VCF_GT_RE = re.compile(r"^[0-9.]+(?:[/|][0-9.]+)*$")
_VCF_INFO_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_BAM_SEQ_CODES = "=ACMGRSVTWYHKDBN"


@dataclass(frozen=True)
class ParseResult:
    format: str
    status: ResultState
    valid: bool | None
    record_count: int | None
    header_present: bool | None
    issues: tuple[FindingDraft, ...] = ()
    metrics: Mapping[str, int | float | str | bool | None] = field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    runtime_seconds: float = 0.0
    compressed: bool = False


class _CompressionReadError(Exception):
    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


class _ScanLimitError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def _compression_error_issue(error: _CompressionReadError) -> FindingDraft:
    if error.kind == "truncated":
        return FindingDraft(
            code="COMPRESSION_TRUNCATED",
            category=FindingCategory.INTEGRITY,
            severity=Severity.HIGH,
            status=ResultState.FAIL,
            message="Compressed content ended before the stream or member was complete.",
            explanation=error.message,
            limitations=("Decompression was attempted only within configured limits.",),
        )
    return FindingDraft(
        code="COMPRESSION_CORRUPT",
        category=FindingCategory.INTEGRITY,
        severity=Severity.HIGH,
        status=ResultState.FAIL,
        message="Compressed content failed integrity checks while reading.",
        explanation=error.message,
        limitations=("Decompression was attempted only within configured limits.",),
    )


def _scan_limit_issue(error: _ScanLimitError) -> FindingDraft:
    return FindingDraft(
        code="FORMAT_SCAN_LIMIT",
        category=FindingCategory.FORMAT_VALIDITY,
        severity=Severity.MEDIUM,
        status=ResultState.NEEDS_REVIEW,
        message="Built-in format scan stopped at a configured inspection limit.",
        explanation=error.message,
        limitations=("The file may be valid beyond the inspected portion.",),
    )


def _finalize(
    *,
    fmt: str,
    issues: list[FindingDraft],
    record_count: int | None,
    header_present: bool | None,
    metrics: Mapping[str, int | float | str | bool | None],
    limitations: tuple[str, ...],
    runtime_seconds: float,
    compressed: bool,
    failed_validity: bool,
) -> ParseResult:
    if any(issue.status == ResultState.FAIL for issue in issues):
        status = ResultState.FAIL
        valid: bool | None = False
    elif any(issue.status == ResultState.NEEDS_REVIEW for issue in issues):
        status = ResultState.NEEDS_REVIEW
        valid = None if not failed_validity else False
    elif any(issue.status == ResultState.WARNING for issue in issues):
        status = ResultState.WARNING
        valid = True
    else:
        status = ResultState.PASS
        valid = True
    return ParseResult(
        format=fmt,
        status=status,
        valid=valid,
        record_count=record_count,
        header_present=header_present,
        issues=tuple(issues),
        metrics=metrics,
        limitations=limitations,
        runtime_seconds=runtime_seconds,
        compressed=compressed,
    )


def _is_compressed_path(path: Path) -> bool:
    with path.open("rb") as handle:
        magic = handle.read(4)
    return magic.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00"))


@contextlib.contextmanager
def _open_bounded_byte_lines(path: Path, settings: Settings) -> Iterator[Iterator[bytes]]:
    """Yield bounded, newline-stripped lines as bytes from plain or compressed files."""
    max_bytes = settings.sentinel_max_decompressed_bytes
    max_line = settings.sentinel_max_line_bytes
    with contextlib.ExitStack() as stack:
        raw = stack.enter_context(path.open("rb"))
        magic = raw.read(4)
        raw.seek(0)
        stream: Any
        if magic.startswith(b"\x1f\x8b"):
            stream = stack.enter_context(gzip.GzipFile(fileobj=raw))
        elif magic.startswith(b"BZh"):
            stream = stack.enter_context(bz2.BZ2File(raw))
        elif magic.startswith(b"\xfd7zXZ\x00"):
            stream = stack.enter_context(lzma.LZMAFile(raw))
        else:
            stream = raw

        def _lines() -> Iterator[bytes]:
            seen = 0
            while True:
                try:
                    chunk = stream.readline(max_line + 1)
                except EOFError as exc:
                    raise _CompressionReadError("truncated", str(exc)) from exc
                except (OSError, zlib.error, lzma.LZMAError) as exc:
                    kind = "truncated" if "ended before" in str(exc).lower() else "corrupt"
                    raise _CompressionReadError(kind, str(exc)) from exc
                if not chunk:
                    return
                if len(chunk) > max_line:
                    raise _ScanLimitError(f"line exceeds {max_line} bytes")
                seen += len(chunk)
                if seen > max_bytes:
                    raise _ScanLimitError(f"decompressed content exceeds {max_bytes} bytes")
                yield chunk.rstrip(b"\r\n")

        yield _lines()


@contextlib.contextmanager
def _open_bounded_lines(path: Path, settings: Settings) -> Iterator[Iterator[str]]:
    with _open_bounded_byte_lines(path, settings) as byte_lines:

        def _text_lines() -> Iterator[str]:
            for chunk in byte_lines:
                yield chunk.decode("utf-8", errors="replace")

        yield _text_lines()


def parse_fastq(path: Path, settings: Settings) -> ParseResult:
    import time

    started = time.monotonic()
    issues: list[FindingDraft] = []
    records = 0
    total_bases = 0
    total_quality = 0
    quality_bases = 0
    n_bases = 0
    compressed = _is_compressed_path(path)
    limitations = (
        "Built-in FASTQ checks assume four-line records and validate the first "
        f"{settings.sentinel_max_records} records at most.",
    )
    try:
        with _open_bounded_byte_lines(path, settings) as lines:
            iterator = iter(lines)
            while True:
                try:
                    header = next(iterator)
                except StopIteration:
                    break
                if not header.startswith(b"@"):
                    issues.append(
                        FindingDraft(
                            code="FASTQ_INVALID_HEADER",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message="FASTQ record header does not start with '@'.",
                        )
                    )
                    break
                if len(header) < 2:
                    issues.append(
                        FindingDraft(
                            code="FASTQ_INVALID_HEADER",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message="FASTQ record header is empty.",
                        )
                    )
                try:
                    sequence = next(iterator)
                    plus = next(iterator)
                    quality = next(iterator)
                except StopIteration:
                    issues.append(
                        FindingDraft(
                            code="FASTQ_TRUNCATED_RECORD",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message="FASTQ file ends with an incomplete four-line record.",
                        )
                    )
                    break
                records += 1
                if len(sequence) == 0:
                    issues.append(
                        FindingDraft(
                            code="FASTQ_EMPTY_SEQUENCE",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message="FASTQ record has an empty sequence line.",
                        )
                    )
                elif _IUPAC_BYTES_RE.fullmatch(sequence) is None:
                    issues.append(
                        FindingDraft(
                            code="FASTQ_INVALID_SEQUENCE",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message=(
                                "FASTQ sequence contains characters outside IUPAC nucleotide codes."
                            ),
                        )
                    )
                if not plus.startswith(b"+"):
                    issues.append(
                        FindingDraft(
                            code="FASTQ_INVALID_SEPARATOR",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message="FASTQ third line does not start with '+'.",
                        )
                    )
                elif len(plus) > 1 and plus[1:] != header[1:]:
                    issues.append(
                        FindingDraft(
                            code="FASTQ_PLUS_MISMATCH",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.MEDIUM,
                            status=ResultState.FAIL,
                            message="FASTQ '+' line identifier does not match the record header.",
                        )
                    )
                if len(sequence) != len(quality):
                    issues.append(
                        FindingDraft(
                            code="FASTQ_LENGTH_MISMATCH",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message="FASTQ sequence and quality lengths differ.",
                        )
                    )
                if quality and (min(quality) < 33 or max(quality) > 126):
                    issues.append(
                        FindingDraft(
                            code="FASTQ_INVALID_QUALITY",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message=(
                                "FASTQ quality contains characters outside printable Phred ASCII."
                            ),
                        )
                    )
                    for code in quality:
                        if 33 <= code <= 126:
                            total_quality += code - 33
                            quality_bases += 1
                else:
                    total_quality += sum(quality) - 33 * len(quality)
                    quality_bases += len(quality)
                n_bases += sequence.count(b"N") + sequence.count(b"n")
                total_bases += len(sequence)
                if records > settings.sentinel_max_records:
                    raise _ScanLimitError(
                        f"record count exceeds configured limit {settings.sentinel_max_records}"
                    )
                if len(issues) > 50:
                    issues.append(
                        FindingDraft(
                            code="FORMAT_SCAN_LIMIT",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.MEDIUM,
                            status=ResultState.NEEDS_REVIEW,
                            message=(
                                "Issue limit reached; remaining FASTQ records were not inspected."
                            ),
                        )
                    )
                    break
    except _CompressionReadError as exc:
        issues.append(_compression_error_issue(exc))
    except _ScanLimitError as exc:
        issues.append(_scan_limit_issue(exc))
    if records == 0 and not any(
        issue.code in ("FASTQ_TRUNCATED_RECORD", "COMPRESSION_CORRUPT", "COMPRESSION_TRUNCATED")
        for issue in issues
    ):
        issues.append(
            FindingDraft(
                code="FASTQ_EMPTY",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.MEDIUM,
                status=ResultState.FAIL,
                message="FASTQ file contains no complete records.",
            )
        )
    mean_quality = total_quality / quality_bases if quality_bases else None
    if records > 0 and mean_quality is not None and mean_quality < 20:
        issues.append(
            FindingDraft(
                code="FASTQ_LOW_MEAN_QUALITY",
                category=FindingCategory.SCIENTIFIC_PLAUSIBILITY,
                severity=Severity.LOW,
                status=ResultState.WARNING,
                message="Mean FASTQ base quality is below Phred 20.",
                explanation="This is a heuristic quality observation, not a proof of invalid data.",
            )
        )
    if total_bases > 0 and n_bases / total_bases > 0.5:
        issues.append(
            FindingDraft(
                code="FASTQ_HIGH_N_FRACTION",
                category=FindingCategory.SCIENTIFIC_PLAUSIBILITY,
                severity=Severity.LOW,
                status=ResultState.WARNING,
                message="More than half of FASTQ bases are ambiguous N calls.",
                explanation="This is a plausibility heuristic, not a format-validity failure.",
            )
        )
    metrics = {
        "record_count": records,
        "total_bases": total_bases,
        "n_fraction": (n_bases / total_bases) if total_bases else None,
        "mean_quality": mean_quality,
    }
    result = _finalize(
        fmt="FASTQ",
        issues=issues,
        record_count=records,
        header_present=None,
        metrics=metrics,
        limitations=limitations,
        runtime_seconds=time.monotonic() - started,
        compressed=compressed,
        failed_validity=any(issue.status == ResultState.FAIL for issue in issues),
    )
    return result


def _fasta_plausibility_issues(
    *,
    record_id: str,
    sequence: str,
    accepted_ids: set[str],
) -> list[FindingDraft]:
    issues: list[FindingDraft] = []
    if record_id in accepted_ids:
        issues.append(
            FindingDraft(
                code="FASTA_DUPLICATE_ID",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.MEDIUM,
                status=ResultState.WARNING,
                message="FASTA sequence identifier is duplicated.",
                explanation=f"Duplicate identifier: {record_id[:80]}",
            )
        )
    else:
        accepted_ids.add(record_id)
    upper = sequence.upper()
    if len(upper) >= 20:
        counts = {base: upper.count(base) for base in ("A", "C", "G", "T", "N")}
        if max(counts.values()) / len(upper) >= 0.9:
            issues.append(
                FindingDraft(
                    code="FASTA_LOW_COMPLEXITY",
                    category=FindingCategory.SCIENTIFIC_PLAUSIBILITY,
                    severity=Severity.LOW,
                    status=ResultState.WARNING,
                    message="A FASTA sequence is dominated by one nucleotide.",
                    explanation="This is a composition heuristic, not a format-validity failure.",
                )
            )
        if upper.count("N") / len(upper) > 0.5:
            issues.append(
                FindingDraft(
                    code="FASTA_HIGH_N_FRACTION",
                    category=FindingCategory.SCIENTIFIC_PLAUSIBILITY,
                    severity=Severity.LOW,
                    status=ResultState.WARNING,
                    message="More than half of a FASTA sequence consists of ambiguous N calls.",
                    explanation="This is a plausibility heuristic, not a format-validity failure.",
                )
            )
    return issues


def parse_fasta(path: Path, settings: Settings) -> ParseResult:
    import time

    started = time.monotonic()
    issues: list[FindingDraft] = []
    records = 0
    total_bases = 0
    header_present = False
    current_id: str | None = None
    sequence_parts: list[str] = []
    accepted_ids: set[str] = set()
    compressed = _is_compressed_path(path)
    limitations = (
        "Built-in FASTA checks validate IUPAC sequence characters and record headers.",
        "Scientific plausibility warnings are simple composition heuristics.",
    )

    def _finish_record() -> None:
        nonlocal current_id, sequence_parts, total_bases
        if current_id is None:
            return
        sequence = "".join(sequence_parts)
        total_bases += len(sequence)
        if not sequence:
            issues.append(
                FindingDraft(
                    code="FASTA_EMPTY_SEQUENCE",
                    category=FindingCategory.FORMAT_VALIDITY,
                    severity=Severity.MEDIUM,
                    status=ResultState.FAIL,
                    message="FASTA record has no sequence data.",
                )
            )
        issues.extend(
            _fasta_plausibility_issues(
                record_id=current_id, sequence=sequence, accepted_ids=accepted_ids
            )
        )
        current_id = None
        sequence_parts = []

    try:
        with _open_bounded_lines(path, settings) as lines:
            saw_any = False
            for line in lines:
                if not line:
                    continue
                saw_any = True
                if line.startswith(">"):
                    _finish_record()
                    if len(line.strip()) < 2:
                        issues.append(
                            FindingDraft(
                                code="FASTA_INVALID_HEADER",
                                category=FindingCategory.FORMAT_VALIDITY,
                                severity=Severity.HIGH,
                                status=ResultState.FAIL,
                                message="FASTA header has no identifier.",
                            )
                        )
                        current_id = ""
                    else:
                        current_id = line[1:].strip().split()[0]
                        header_present = True
                    records += 1
                    if records > settings.sentinel_max_records:
                        raise _ScanLimitError(
                            f"record count exceeds configured limit {settings.sentinel_max_records}"
                        )
                else:
                    if current_id is None:
                        issues.append(
                            FindingDraft(
                                code="FASTA_INVALID_HEADER",
                                category=FindingCategory.FORMAT_VALIDITY,
                                severity=Severity.HIGH,
                                status=ResultState.FAIL,
                                message="FASTA sequence data appears before the first '>' header.",
                            )
                        )
                        break
                    if _IUPAC_RE.fullmatch(line) is None:
                        issues.append(
                            FindingDraft(
                                code="FASTA_INVALID_SEQUENCE",
                                category=FindingCategory.FORMAT_VALIDITY,
                                severity=Severity.HIGH,
                                status=ResultState.FAIL,
                                message="FASTA sequence contains invalid characters or whitespace.",
                            )
                        )
                    sequence_parts.append(line)
                if len(issues) > 50:
                    issues.append(
                        FindingDraft(
                            code="FORMAT_SCAN_LIMIT",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.MEDIUM,
                            status=ResultState.NEEDS_REVIEW,
                            message=(
                                "Issue limit reached; remaining FASTA records were not inspected."
                            ),
                        )
                    )
                    break
            _finish_record()
            if not saw_any:
                issues.append(
                    FindingDraft(
                        code="FASTA_EMPTY",
                        category=FindingCategory.FORMAT_VALIDITY,
                        severity=Severity.MEDIUM,
                        status=ResultState.FAIL,
                        message="FASTA file is empty.",
                    )
                )
    except _CompressionReadError as exc:
        issues.append(_compression_error_issue(exc))
    except _ScanLimitError as exc:
        issues.append(_scan_limit_issue(exc))
    if records == 0 and not any(issue.code == "FASTA_EMPTY" for issue in issues):
        issues.append(
            FindingDraft(
                code="FASTA_EMPTY",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.MEDIUM,
                status=ResultState.FAIL,
                message="FASTA file contains no records.",
            )
        )
    result = _finalize(
        fmt="FASTA",
        issues=issues,
        record_count=records,
        header_present=header_present,
        metrics={"record_count": records, "total_bases": total_bases},
        limitations=limitations,
        runtime_seconds=time.monotonic() - started,
        compressed=compressed,
        failed_validity=any(issue.status == ResultState.FAIL for issue in issues),
    )
    return result


def _validate_vcf_record(
    fields: list[str],
    columns: list[str],
    line_number: int,
    issues: list[FindingDraft],
) -> tuple[int, int]:
    """Validate one VCF data row. Return (genotype_calls, missing_genotypes)."""
    if len(fields) != len(columns):
        issues.append(
            FindingDraft(
                code="VCF_COLUMN_COUNT",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.HIGH,
                status=ResultState.FAIL,
                message="VCF record column count does not match the #CHROM header.",
                explanation=(
                    f"Line {line_number} has {len(fields)} fields; header has {len(columns)}."
                ),
            )
        )
    if len(fields) < 8:
        return 0, 0
    chrom, pos, variant_id, ref, alt, qual, filter_value, info = fields[:8]
    if not chrom or any(character.isspace() for character in chrom):
        issues.append(
            FindingDraft(
                code="VCF_INVALID_CHROM",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.HIGH,
                status=ResultState.FAIL,
                message="VCF CHROM field is empty or contains whitespace.",
            )
        )
    try:
        position = int(pos)
        if position <= 0:
            raise ValueError
    except ValueError:
        issues.append(
            FindingDraft(
                code="VCF_INVALID_POS",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.HIGH,
                status=ResultState.FAIL,
                message="VCF POS field must be a positive integer.",
                explanation=f"Line {line_number} has POS value '{pos[:40]}'.",
            )
        )
    if variant_id != "." and _VCF_ID_RE.fullmatch(variant_id) is None:
        issues.append(
            FindingDraft(
                code="VCF_INVALID_ID",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.MEDIUM,
                status=ResultState.FAIL,
                message="VCF ID field contains unsupported characters.",
            )
        )
    if re.fullmatch(r"[ACGTNacgtn]+", ref) is None:
        issues.append(
            FindingDraft(
                code="VCF_INVALID_REF",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.HIGH,
                status=ResultState.FAIL,
                message="VCF REF field must contain nucleotide bases.",
            )
        )
    alt_parts = alt.split(",")
    if not alt or any(not part or any(ch.isspace() for ch in part) for part in alt_parts):
        issues.append(
            FindingDraft(
                code="VCF_INVALID_ALT",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.HIGH,
                status=ResultState.FAIL,
                message="VCF ALT field must contain non-empty comma-separated alleles.",
            )
        )
    if qual != ".":
        try:
            qual_value = float(qual)
            if qual_value < 0 or qual_value != qual_value or qual_value == float("inf"):
                raise ValueError
        except ValueError:
            issues.append(
                FindingDraft(
                    code="VCF_INVALID_QUAL",
                    category=FindingCategory.FORMAT_VALIDITY,
                    severity=Severity.MEDIUM,
                    status=ResultState.FAIL,
                    message="VCF QUAL field must be '.' or a non-negative number.",
                )
            )
    if filter_value not in (".", "PASS") and any(
        _VCF_FILTER_RE.fullmatch(part) is None for part in filter_value.split(";")
    ):
        issues.append(
            FindingDraft(
                code="VCF_INVALID_FILTER",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.MEDIUM,
                status=ResultState.FAIL,
                message="VCF FILTER field contains an invalid token.",
            )
        )
    if info != ".":
        for token in info.split(";"):
            if not token:
                issues.append(
                    FindingDraft(
                        code="VCF_INVALID_INFO",
                        category=FindingCategory.FORMAT_VALIDITY,
                        severity=Severity.MEDIUM,
                        status=ResultState.FAIL,
                        message="VCF INFO field contains an empty token.",
                    )
                )
                break
            key = token.split("=", 1)[0]
            if _VCF_INFO_KEY_RE.fullmatch(key) is None:
                issues.append(
                    FindingDraft(
                        code="VCF_INVALID_INFO",
                        category=FindingCategory.FORMAT_VALIDITY,
                        severity=Severity.MEDIUM,
                        status=ResultState.FAIL,
                        message="VCF INFO field contains an invalid key.",
                    )
                )
                break
    genotype_calls = 0
    missing_genotypes = 0
    if len(columns) > 8:
        format_keys = fields[8].split(":") if len(fields) > 8 else []
        if (
            not format_keys
            or any(_VCF_FORMAT_KEY_RE.fullmatch(key) is None for key in format_keys)
            or len(set(format_keys)) != len(format_keys)
        ):
            issues.append(
                FindingDraft(
                    code="VCF_INVALID_FORMAT",
                    category=FindingCategory.FORMAT_VALIDITY,
                    severity=Severity.MEDIUM,
                    status=ResultState.FAIL,
                    message="VCF FORMAT field is missing or contains invalid keys.",
                )
            )
            format_keys = []
        for sample in fields[9:]:
            if sample == ".":
                if format_keys:
                    genotype_calls += 1
                    missing_genotypes += 1
                continue
            values = sample.split(":")
            if format_keys and len(values) > len(format_keys):
                issues.append(
                    FindingDraft(
                        code="VCF_INVALID_SAMPLE",
                        category=FindingCategory.FORMAT_VALIDITY,
                        severity=Severity.MEDIUM,
                        status=ResultState.FAIL,
                        message="VCF sample field has more values than the FORMAT field declares.",
                    )
                )
            if "GT" in format_keys:
                genotype_calls += 1
                gt_value = (
                    values[format_keys.index("GT")]
                    if format_keys.index("GT") < len(values)
                    else "."
                )
                if gt_value in (".", "./.", ".|."):
                    missing_genotypes += 1
                elif _VCF_GT_RE.fullmatch(gt_value) is None:
                    issues.append(
                        FindingDraft(
                            code="VCF_INVALID_GENOTYPE",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.MEDIUM,
                            status=ResultState.FAIL,
                            message="VCF sample GT value is not a valid genotype.",
                        )
                    )
    return genotype_calls, missing_genotypes


def parse_vcf(path: Path, settings: Settings) -> ParseResult:
    import time

    started = time.monotonic()
    issues: list[FindingDraft] = []
    records = 0
    header_present = False
    columns: list[str] | None = None
    saw_fileformat = False
    first_content_line = True
    genotype_calls = 0
    missing_genotypes = 0
    compressed = _is_compressed_path(path)
    limitations = (
        "Built-in VCF checks cover VCF 4.x header/column structure and common field syntax.",
        "They do not validate biological truth, contig reference bases, or every INFO/FORMAT "
        "definition.",
    )
    required_columns = ["#CHROM", "POS", "ID", "REF", "ALT", "QUAL", "FILTER", "INFO"]
    try:
        with _open_bounded_lines(path, settings) as lines:
            for line_number, line in enumerate(lines, start=1):
                if first_content_line:
                    first_content_line = False
                    if line.startswith("##fileformat=VCFv"):
                        saw_fileformat = True
                    else:
                        issues.append(
                            FindingDraft(
                                code="VCF_MISSING_FILEFORMAT",
                                category=FindingCategory.FORMAT_VALIDITY,
                                severity=Severity.HIGH,
                                status=ResultState.FAIL,
                                message="VCF first line must declare ##fileformat=VCFv.",
                            )
                        )
                if line.startswith("##"):
                    continue
                if line.startswith("#CHROM"):
                    header_present = True
                    columns = line.split("\t")
                    if (
                        len(columns) < 8
                        or columns[:8] != required_columns
                        or (len(columns) == 9)
                        or (len(columns) > 8 and columns[8] != "FORMAT")
                    ):
                        issues.append(
                            FindingDraft(
                                code="VCF_MISSING_COLUMNS",
                                category=FindingCategory.FORMAT_VALIDITY,
                                severity=Severity.HIGH,
                                status=ResultState.FAIL,
                                message=(
                                    "VCF #CHROM header has missing or out-of-order required "
                                    "columns."
                                ),
                            )
                        )
                    if len(columns) > 9 and len(set(columns[9:])) != len(columns[9:]):
                        issues.append(
                            FindingDraft(
                                code="VCF_DUPLICATE_SAMPLE",
                                category=FindingCategory.FORMAT_VALIDITY,
                                severity=Severity.MEDIUM,
                                status=ResultState.FAIL,
                                message="VCF header contains duplicate sample column names.",
                            )
                        )
                    continue
                if line.startswith("#"):
                    issues.append(
                        FindingDraft(
                            code="VCF_INVALID_HEADER",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.MEDIUM,
                            status=ResultState.FAIL,
                            message="VCF contains an unrecognized header line.",
                        )
                    )
                    continue
                if not line:
                    continue
                if columns is None:
                    issues.append(
                        FindingDraft(
                            code="VCF_MISSING_COLUMNS",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.HIGH,
                            status=ResultState.FAIL,
                            message="VCF data appears before the #CHROM header.",
                        )
                    )
                    break
                records += 1
                if records > settings.sentinel_max_records:
                    raise _ScanLimitError(
                        f"record count exceeds configured limit {settings.sentinel_max_records}"
                    )
                calls, missing = _validate_vcf_record(
                    line.split("\t"), columns, line_number, issues
                )
                genotype_calls += calls
                missing_genotypes += missing
                if len(issues) > 50:
                    issues.append(
                        FindingDraft(
                            code="FORMAT_SCAN_LIMIT",
                            category=FindingCategory.FORMAT_VALIDITY,
                            severity=Severity.MEDIUM,
                            status=ResultState.NEEDS_REVIEW,
                            message=(
                                "Issue limit reached; remaining VCF records were not inspected."
                            ),
                        )
                    )
                    break
    except _CompressionReadError as exc:
        issues.append(_compression_error_issue(exc))
    except _ScanLimitError as exc:
        issues.append(_scan_limit_issue(exc))
    if not saw_fileformat and not first_content_line:
        pass
    elif not saw_fileformat and first_content_line:
        issues.append(
            FindingDraft(
                code="VCF_EMPTY",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.MEDIUM,
                status=ResultState.FAIL,
                message="VCF file is empty.",
            )
        )
    elif not header_present and not any(issue.code == "COMPRESSION_CORRUPT" for issue in issues):
        issues.append(
            FindingDraft(
                code="VCF_MISSING_COLUMNS",
                category=FindingCategory.FORMAT_VALIDITY,
                severity=Severity.HIGH,
                status=ResultState.FAIL,
                message="VCF file has no #CHROM header line.",
            )
        )
    missing_rate = (missing_genotypes / genotype_calls) if genotype_calls else None
    if missing_rate is not None and missing_rate > 0.5:
        issues.append(
            FindingDraft(
                code="VCF_HIGH_MISSING_GENOTYPE_RATE",
                category=FindingCategory.SCIENTIFIC_PLAUSIBILITY,
                severity=Severity.LOW,
                status=ResultState.WARNING,
                message="More than half of VCF sample genotypes are missing.",
                explanation="This is a completeness heuristic, not a format-validity failure.",
            )
        )
    result = _finalize(
        fmt="VCF",
        issues=issues,
        record_count=records,
        header_present=header_present,
        metrics={
            "record_count": records,
            "genotype_calls": genotype_calls,
            "missing_genotype_rate": missing_rate,
        },
        limitations=limitations,
        runtime_seconds=time.monotonic() - started,
        compressed=compressed,
        failed_validity=any(issue.status == ResultState.FAIL for issue in issues),
    )
    return result


class _BgzfEof(Exception):
    pass


class BgzfReader:
    """Bounded BGZF block reader that validates block structure, sizes, CRC32, and ISIZE."""

    def __init__(self, path: Path, *, max_total_bytes: int) -> None:
        self._handle = path.open("rb")
        self._max_total_bytes = max_total_bytes
        self._buffer = bytearray()
        self._total = 0
        self._eof = False
        self.saw_eof_marker = False
        self.blocks_read = 0

    def close(self) -> None:
        self._handle.close()

    def _read_exact_raw(self, count: int) -> bytes:
        chunks: list[bytes] = []
        remaining = count
        while remaining > 0:
            chunk = self._handle.read(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _load_block(self) -> bool:
        header = self._read_exact_raw(12)
        if not header:
            self._eof = True
            return False
        if len(header) < 12:
            raise _CompressionReadError("truncated", "BGZF block header is truncated.")
        if header[0:2] != b"\x1f\x8b" or header[2] != 8 or not (header[3] & 0x04):
            raise _CompressionReadError("corrupt", "BAM is not BGZF-compressed.")
        xlen = struct.unpack_from("<H", header, 10)[0]
        maybe_extra = self._read_exact_raw(xlen)
        if len(maybe_extra) < xlen:
            raise _CompressionReadError("truncated", "BGZF extra header is truncated.")
        extra = maybe_extra
        bsize: int | None = None
        index = 0
        while index + 4 <= len(extra):
            subfield_id = extra[index : index + 2]
            subfield_len = struct.unpack_from("<H", extra, index + 2)[0]
            if subfield_id == b"BC" and subfield_len == 2 and index + 6 <= len(extra):
                bsize = struct.unpack_from("<H", extra, index + 4)[0]
                break
            index += 4 + subfield_len
        if bsize is None:
            raise _CompressionReadError("corrupt", "BGZF block is missing the BC size subfield.")
        total_block_size = bsize + 1
        header_size = 12 + xlen
        if total_block_size < header_size + 8 or total_block_size > 65_536 + 1024:
            raise _CompressionReadError("corrupt", "BGZF block size is out of range.")
        rest = self._read_exact_raw(total_block_size - header_size)
        if len(rest) < total_block_size - header_size:
            raise _CompressionReadError("truncated", "BGZF block payload is truncated.")
        compressed = rest[:-8]
        crc_expected, isize_expected = struct.unpack("<II", rest[-8:])
        if isize_expected > 65_536:
            raise _CompressionReadError("corrupt", "BGZF uncompressed block size is too large.")
        try:
            decompressor = zlib.decompressobj(-15)
            data = decompressor.decompress(compressed, 65_537)
            data += decompressor.flush()
        except zlib.error as exc:
            raise _CompressionReadError(
                "corrupt", f"BGZF deflate stream is invalid: {exc}"
            ) from exc
        if len(data) != isize_expected or (zlib.crc32(data) & 0xFFFFFFFF) != crc_expected:
            raise _CompressionReadError("corrupt", "BGZF block CRC32 or ISIZE check failed.")
        if not decompressor.eof:
            raise _CompressionReadError("corrupt", "BGZF deflate stream did not end cleanly.")
        self.blocks_read += 1
        if isize_expected == 0:
            self.saw_eof_marker = True
            return self._load_block()
        self._total += len(data)
        if self._total > self._max_total_bytes:
            raise _ScanLimitError(
                f"decompressed BAM content exceeds configured limit {self._max_total_bytes} bytes"
            )
        self._buffer.extend(data)
        return True

    def read(self, count: int) -> bytes:
        if count <= 0:
            return b""
        while len(self._buffer) < count and not self._eof:
            if not self._load_block():
                break
        if not self._buffer:
            return b""
        take = min(count, len(self._buffer))
        result = bytes(self._buffer[:take])
        del self._buffer[:take]
        return result

    def read_exact(self, count: int) -> bytes:
        data = self.read(count)
        if len(data) != count:
            raise _BgzfEof
        return data


def _bam_aux_valid(aux: bytes) -> bool:
    index = 0
    fixed_sizes = {"A": 1, "c": 1, "C": 1, "s": 2, "S": 2, "i": 4, "I": 4, "f": 4}
    while index < len(aux):
        if index + 3 > len(aux):
            return False
        if not (aux[index : index + 2].isalnum()):
            return False
        value_type = chr(aux[index + 2])
        index += 3
        if value_type in fixed_sizes:
            size = fixed_sizes[value_type]
            if index + size > len(aux):
                return False
            index += size
        elif value_type in ("Z", "H"):
            terminator = aux.find(b"\x00", index)
            if terminator == -1:
                return False
            index = terminator + 1
        elif value_type == "B":
            if index + 5 > len(aux):
                return False
            subtype = chr(aux[index])
            if subtype not in fixed_sizes:
                return False
            count = struct.unpack_from("<I", aux, index + 1)[0]
            index += 5
            element_size = fixed_sizes[subtype]
            if count > len(aux) // element_size or index + count * element_size > len(aux):
                return False
            index += count * element_size
        else:
            return False
    return index == len(aux)


def _bam_record_error(
    message: str,
    *,
    category: FindingCategory = FindingCategory.FORMAT_VALIDITY,
    code: str = "BAM_INVALID_RECORD",
) -> FindingDraft:
    return FindingDraft(
        code=code,
        category=category,
        severity=Severity.HIGH,
        status=ResultState.FAIL,
        message=message,
    )


def parse_bam(path: Path, settings: Settings) -> ParseResult:
    import time

    started = time.monotonic()
    issues: list[FindingDraft] = []
    records = 0
    header_present = False
    mapped_reads = 0
    total_bases = 0
    n_bases = 0
    quality_sum = 0
    quality_count = 0
    reader: BgzfReader | None = None
    limitations = (
        "Built-in BAM checks validate BGZF blocks, header records, alignment record framing, "
        "CIGAR query length, reference indices, and auxiliary field framing.",
        "They do not validate alignment correctness, biological plausibility, or every BAM "
        "optional tag.",
    )
    try:
        reader = BgzfReader(path, max_total_bytes=settings.sentinel_max_decompressed_bytes)
        raw = reader.read(4)
        if len(raw) < 4:
            if raw == b"BAM\x01":
                raise _BgzfEof
            if raw.startswith(b"\x1f\x8b"):
                raise _CompressionReadError("corrupt", "BAM BGZF stream has no BAM magic.")
            raise _CompressionReadError("corrupt", "BAM file is not BGZF-compressed.")
        if raw != b"BAM\x01":
            issues.append(_bam_record_error("BAM magic is not BAM\\x01.", code="BAM_INVALID_MAGIC"))
            raise _BgzfEof
        l_text = struct.unpack("<i", reader.read_exact(4))[0]
        if l_text < 0 or l_text > settings.sentinel_max_decompressed_bytes:
            issues.append(
                _bam_record_error(
                    "BAM header text length is invalid.",
                    category=FindingCategory.FORMAT_VALIDITY,
                    code="BAM_INVALID_HEADER",
                )
            )
            raise _BgzfEof
        header_text = reader.read_exact(l_text) if l_text else b""
        header_present = l_text > 0
        if header_text and not header_text.startswith(b"@"):
            issues.append(
                FindingDraft(
                    code="BAM_INVALID_HEADER",
                    category=FindingCategory.FORMAT_VALIDITY,
                    severity=Severity.MEDIUM,
                    status=ResultState.FAIL,
                    message="BAM header text is present but does not start with a SAM header tag.",
                )
            )
        n_ref = struct.unpack("<i", reader.read_exact(4))[0]
        if n_ref < 0 or n_ref > 1_000_000:
            issues.append(
                _bam_record_error("BAM reference count is invalid.", code="BAM_INVALID_HEADER")
            )
            raise _BgzfEof
        for _ in range(n_ref):
            l_name = struct.unpack("<i", reader.read_exact(4))[0]
            if l_name < 2 or l_name > 1024:
                issues.append(
                    _bam_record_error(
                        "BAM reference name length is invalid.", code="BAM_INVALID_REFERENCE"
                    )
                )
                raise _BgzfEof
            name_raw = reader.read_exact(l_name)
            if not name_raw.endswith(b"\x00"):
                issues.append(
                    _bam_record_error(
                        "BAM reference name is not NUL-terminated.", code="BAM_INVALID_REFERENCE"
                    )
                )
                raise _BgzfEof
            l_ref = struct.unpack("<i", reader.read_exact(4))[0]
            if l_ref <= 0:
                issues.append(
                    _bam_record_error(
                        "BAM reference length must be positive.", code="BAM_INVALID_REFERENCE"
                    )
                )
                raise _BgzfEof
        while True:
            size_raw = reader.read(4)
            if not size_raw:
                break
            if len(size_raw) < 4:
                issues.append(
                    FindingDraft(
                        code="BAM_TRUNCATED",
                        category=FindingCategory.INTEGRITY,
                        severity=Severity.HIGH,
                        status=ResultState.FAIL,
                        message="BAM ends inside an alignment block size field.",
                    )
                )
                break
            block_size = struct.unpack("<i", size_raw)[0]
            if block_size < 32 or block_size > settings.sentinel_max_decompressed_bytes:
                issues.append(
                    _bam_record_error(
                        "BAM alignment block size is invalid.", code="BAM_INVALID_RECORD"
                    )
                )
                break
            record_data = reader.read(block_size)
            if len(record_data) < block_size:
                issues.append(
                    FindingDraft(
                        code="BAM_TRUNCATED",
                        category=FindingCategory.INTEGRITY,
                        severity=Severity.HIGH,
                        status=ResultState.FAIL,
                        message="BAM ends inside an alignment record.",
                    )
                )
                break
            (
                ref_id,
                pos,
                l_read_name,
                _mapq,
                _bin,
                n_cigar_op,
                flag,
                l_seq,
                next_ref_id,
                next_pos,
                _tlen,
            ) = struct.unpack_from("<iiBBHHHiiii", record_data, 0)
            if (
                ref_id < -1
                or ref_id >= n_ref
                or next_ref_id < -1
                or next_ref_id >= n_ref
                or pos < -1
                or next_pos < -1
                or l_read_name < 2
                or l_seq < 0
                or n_cigar_op > 65_535
            ):
                issues.append(_bam_record_error("BAM alignment fixed fields are out of range."))
                break
            offset = 32
            offset += l_read_name
            cigar_bytes = n_cigar_op * 4
            seq_bytes = (l_seq + 1) // 2
            qual_bytes = l_seq
            if offset + cigar_bytes + seq_bytes + qual_bytes > block_size:
                issues.append(
                    _bam_record_error("BAM alignment variable fields exceed the record size.")
                )
                break
            read_name_raw = record_data[32 : 32 + l_read_name]
            if not read_name_raw.endswith(b"\x00") or len(read_name_raw.strip(b"\x00")) == 0:
                issues.append(_bam_record_error("BAM read name is not NUL-terminated or is empty."))
                break
            cigar = record_data[offset : offset + cigar_bytes]
            offset += cigar_bytes
            query_length = 0
            cigar_valid = True
            for cigar_index in range(n_cigar_op):
                cigar_value = struct.unpack_from("<I", cigar, cigar_index * 4)[0]
                operation = cigar_value & 0xF
                length = cigar_value >> 4
                if operation > 8 or length > l_seq + 1:
                    cigar_valid = False
                    break
                if operation in (0, 1, 4, 7, 8):
                    query_length += length
            if not cigar_valid or (n_cigar_op > 0 and query_length != l_seq):
                issues.append(
                    FindingDraft(
                        code="BAM_INVALID_CIGAR",
                        category=FindingCategory.FORMAT_VALIDITY,
                        severity=Severity.HIGH,
                        status=ResultState.FAIL,
                        message=(
                            "BAM CIGAR is invalid or its query length does not match the "
                            "sequence length."
                        ),
                    )
                )
                break
            seq_data = record_data[offset : offset + seq_bytes]
            offset += seq_bytes
            qual_data = record_data[offset : offset + qual_bytes]
            offset += qual_bytes
            aux_data = record_data[offset:]
            if not _bam_aux_valid(aux_data):
                issues.append(_bam_record_error("BAM auxiliary fields are malformed."))
                break
            total_bases += l_seq
            for base_index in range(l_seq):
                byte = seq_data[base_index // 2]
                code = (byte >> 4) if base_index % 2 == 0 else (byte & 0x0F)
                if code == 15:
                    n_bases += 1
            quality_invalid = False
            for quality_byte in qual_data:
                if quality_byte != 255 and quality_byte > 93:
                    quality_invalid = True
                    break
                if quality_byte != 255:
                    quality_sum += quality_byte
                    quality_count += 1
            if quality_invalid:
                issues.append(
                    FindingDraft(
                        code="BAM_INVALID_QUALITY",
                        category=FindingCategory.FORMAT_VALIDITY,
                        severity=Severity.MEDIUM,
                        status=ResultState.FAIL,
                        message="BAM base quality value is outside 0-93 or missing (255).",
                    )
                )
                break
            if (flag & 0x4) == 0:
                mapped_reads += 1
            records += 1
            if records > settings.sentinel_max_records:
                raise _ScanLimitError(
                    f"record count exceeds configured limit {settings.sentinel_max_records}"
                )
        if (
            reader is not None
            and not reader.saw_eof_marker
            and not any(
                issue.code in ("COMPRESSION_CORRUPT", "COMPRESSION_TRUNCATED") for issue in issues
            )
        ):
            issues.append(
                FindingDraft(
                    code="BAM_EOF_MARKER_MISSING",
                    category=FindingCategory.INTEGRITY,
                    severity=Severity.HIGH,
                    status=ResultState.FAIL,
                    message="BAM BGZF stream has no terminal empty BGZF block.",
                    explanation="The BAM EOF marker is missing, which can indicate truncation.",
                )
            )
    except _BgzfEof:
        if not any(issue.status == ResultState.FAIL for issue in issues):
            issues.append(
                FindingDraft(
                    code="BAM_TRUNCATED",
                    category=FindingCategory.INTEGRITY,
                    severity=Severity.HIGH,
                    status=ResultState.FAIL,
                    message="BAM stream ends before the header or record is complete.",
                )
            )
    except _CompressionReadError as exc:
        issues.append(_compression_error_issue(exc))
    except _ScanLimitError as exc:
        issues.append(_scan_limit_issue(exc))
    finally:
        if reader is not None:
            reader.close()
    if records > 0 and total_bases > 0 and n_bases / total_bases > 0.5:
        issues.append(
            FindingDraft(
                code="BAM_HIGH_N_FRACTION",
                category=FindingCategory.SCIENTIFIC_PLAUSIBILITY,
                severity=Severity.LOW,
                status=ResultState.WARNING,
                message="More than half of BAM alignment bases are ambiguous N calls.",
                explanation="This is a plausibility heuristic, not a format-validity failure.",
            )
        )
    if records > 0 and mapped_reads == 0:
        issues.append(
            FindingDraft(
                code="BAM_NO_MAPPED_READS",
                category=FindingCategory.SCIENTIFIC_PLAUSIBILITY,
                severity=Severity.LOW,
                status=ResultState.WARNING,
                message="BAM contains no mapped alignments.",
                explanation=(
                    "Unmapped-only BAM files are valid; this is a plausibility observation."
                ),
            )
        )
    return _finalize(
        fmt="BAM",
        issues=issues,
        record_count=records if reader is not None and reader.blocks_read > 0 else None,
        header_present=header_present,
        metrics={
            "record_count": records,
            "mapped_reads": mapped_reads,
            "total_bases": total_bases,
            "n_fraction": (n_bases / total_bases) if total_bases else None,
            "mean_quality": (quality_sum / quality_count) if quality_count else None,
        },
        limitations=limitations,
        runtime_seconds=time.monotonic() - started,
        compressed=True,
        failed_validity=any(issue.status == ResultState.FAIL for issue in issues),
    )


FORMAT_PARSERS = {
    "FASTQ": parse_fastq,
    "FASTA": parse_fasta,
    "VCF": parse_vcf,
    "BAM": parse_bam,
}
