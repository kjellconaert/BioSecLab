"""File identification from extension, magic bytes, and bounded content clues."""

from __future__ import annotations

import bz2
import gzip
import lzma
import zlib
from pathlib import Path
from typing import Literal

from bioseclab.modules.sentinel.models import IdentificationResult

SUPPORTED_FORMATS = ("FASTQ", "FASTA", "VCF", "BAM")
PROBE_BYTES = 65_536
_TAR_OFFSET = 257
_TAR_MAGIC = b"ustar"


def extension_info(filename: str) -> tuple[str | None, str | None, str | None]:
    """Return (format, compression, normalized extension) from a filename."""
    lower = Path(filename).name.lower()
    compound: list[tuple[str, str | None, str | None]] = [
        (".fastq.gz", "FASTQ", "gzip"),
        (".fq.gz", "FASTQ", "gzip"),
        (".fasta.gz", "FASTA", "gzip"),
        (".fa.gz", "FASTA", "gzip"),
        (".fna.gz", "FASTA", "gzip"),
        (".faa.gz", "FASTA", "gzip"),
        (".vcf.gz", "VCF", "gzip"),
        (".bam.gz", "BAM", "gzip"),
        (".tar.gz", "ARCHIVE", "gzip"),
        (".tar.bz2", "ARCHIVE", "bzip2"),
        (".tar.xz", "ARCHIVE", "xz"),
        (".tgz", "ARCHIVE", "gzip"),
        (".tbz2", "ARCHIVE", "bzip2"),
        (".txz", "ARCHIVE", "xz"),
    ]
    for suffix, fmt, compression in compound:
        if lower.endswith(suffix):
            return fmt, compression, suffix
    simple: dict[str, tuple[str | None, str | None]] = {
        ".fastq": ("FASTQ", None),
        ".fq": ("FASTQ", None),
        ".fasta": ("FASTA", None),
        ".fa": ("FASTA", None),
        ".fna": ("FASTA", None),
        ".faa": ("FASTA", None),
        ".vcf": ("VCF", None),
        ".bam": ("BAM", None),
        ".zip": ("ARCHIVE", None),
        ".tar": ("ARCHIVE", None),
        ".gz": (None, "gzip"),
        ".bz2": (None, "bzip2"),
        ".xz": (None, "xz"),
        ".7z": (None, None),
        ".rar": (None, None),
    }
    suffix = Path(lower).suffix
    if suffix in simple:
        fmt, compression = simple[suffix]
        return fmt, compression, suffix
    return None, None, suffix or None


def _read_probe(path: Path, limit: int = PROBE_BYTES) -> bytes:
    with path.open("rb") as handle:
        return handle.read(limit)


def _is_bgzf_header(head: bytes) -> bool:
    if len(head) < 18 or head[0:2] != b"\x1f\x8b" or not (head[3] & 0x04):
        return False
    xlen = int.from_bytes(head[10:12], "little")
    extra_end = 12 + xlen
    if extra_end > len(head):
        return False
    extra = head[12:extra_end]
    index = 0
    while index + 4 <= len(extra):
        subfield_id = extra[index : index + 2]
        subfield_len = int.from_bytes(extra[index + 2 : index + 4], "little")
        if subfield_id == b"BC" and subfield_len == 2 and index + 6 <= len(extra):
            return True
        index += 4 + subfield_len
    return False


def _decompress_probe(path: Path, compression: str) -> tuple[bytes, str | None]:
    """Read a bounded prefix of decompressed bytes. Returns (bytes, error_kind)."""
    try:
        if compression == "gzip":
            with gzip.open(path, "rb") as handle:
                data = handle.read(PROBE_BYTES)
        elif compression == "bzip2":
            with bz2.open(path, "rb") as handle:
                data = handle.read(PROBE_BYTES)
        else:
            with lzma.open(path, "rb") as handle:
                data = handle.read(PROBE_BYTES)
        return data, None
    except EOFError:
        return b"", "truncated"
    except (OSError, zlib.error, lzma.LZMAError) as exc:
        text = str(exc).lower()
        if "ended before" in text or "truncated" in text:
            return b"", "truncated"
        return b"", "corrupt"


def _looks_like_tar(data: bytes) -> bool:
    return len(data) >= _TAR_OFFSET + len(_TAR_MAGIC) and data[_TAR_OFFSET : _TAR_OFFSET + 5] == (
        _TAR_MAGIC
    )


def sniff_content(data: bytes) -> tuple[str | None, str]:
    """Return (content_format, note) from a bounded content sample."""
    if not data:
        return None, "content probe was empty"
    if data.startswith(b"BAM\x01"):
        return "BAM", "BAM binary magic"
    if data.startswith(b"BAM") and len(data) >= 4:
        return "BAM", "BAM-like binary prefix with an invalid version byte"
    if _looks_like_tar(data):
        return "ARCHIVE", "tar header magic"
    if b"\x00" in data:
        return None, "binary content without a supported format signature"
    text = data.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.splitlines()
    for index, raw_line in enumerate(lines):
        line = raw_line.rstrip("\r")
        if not line:
            continue
        if line.startswith("##fileformat=VCF") or line.startswith("#CHROM\tPOS\t"):
            return "VCF", "VCF header clue"
        if line.startswith(">"):
            return "FASTA", "FASTA header clue"
        if line.startswith("@"):
            if index + 2 < len(lines) and lines[index + 2].rstrip("\r").startswith("+"):
                return "FASTQ", "four-line FASTQ clue"
            if len(line) > 1:
                return "FASTQ", "FASTQ header prefix clue"
            return None, "ambiguous '@' text"
        if line.startswith("#CHROM\t"):
            return "VCF", "VCF column header clue"
        return None, "unrecognized text prefix"
    return None, "text had no non-empty lines"


def identify_path(path: Path, *, original_filename: str | None = None) -> IdentificationResult:
    """Identify a file without executing it and without trusting its extension."""
    file_path = Path(path)
    filename = original_filename or file_path.name
    ext_format, ext_compression, normalized_ext = extension_info(filename)
    head = _read_probe(file_path)
    notes: list[str] = []

    magic_description = "unknown"
    compression: str | None = None
    archive_kind: str | None = None
    detected_format = "UNKNOWN"
    content_format: str | None = None
    is_archive = False
    active_content = False
    corrupt_compression = False
    confidence: Literal["high", "medium", "low"] = "low"

    if head.startswith(b"\x7fELF"):
        active_content = True
        magic_description = "ELF executable"
        detected_format = "ACTIVE_CONTENT"
        content_format = "ACTIVE_CONTENT"
    elif head.startswith(b"#!"):
        active_content = True
        magic_description = "script interpreter line"
        detected_format = "ACTIVE_CONTENT"
        content_format = "ACTIVE_CONTENT"
    elif head[:2] == b"MZ" and len(head) >= 64:
        active_content = True
        magic_description = "DOS/PE executable header"
        detected_format = "ACTIVE_CONTENT"
        content_format = "ACTIVE_CONTENT"
    elif head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe"):
        active_content = True
        magic_description = "Mach-O executable header"
        detected_format = "ACTIVE_CONTENT"
        content_format = "ACTIVE_CONTENT"
    elif head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        active_content = True
        magic_description = "OLE compound document (may contain macros)"
        detected_format = "ACTIVE_CONTENT"
        content_format = "ACTIVE_CONTENT"
    elif head.startswith(b"\x1f\x8b"):
        magic_description = "gzip"
        compression = "bgzf" if _is_bgzf_header(head) else "gzip"
        inner, error_kind = _decompress_probe(file_path, "gzip")
        if error_kind is not None:
            corrupt_compression = True
            is_archive = True
            archive_kind = "gzip"
            notes.append(f"gzip decompression probe failed: {error_kind}")
        else:
            inner_format, inner_note = sniff_content(inner)
            notes.append(inner_note)
            if inner_format == "BAM":
                detected_format = "BAM"
                content_format = "BAM"
                confidence = "high"
                if compression != "bgzf":
                    notes.append("BAM content is inside plain gzip, not BGZF")
            elif inner_format in ("FASTQ", "FASTA", "VCF"):
                detected_format = inner_format
                content_format = inner_format
                confidence = "high"
            elif inner_format == "ARCHIVE":
                detected_format = "ARCHIVE"
                content_format = "ARCHIVE"
                is_archive = True
                archive_kind = "tar"
                confidence = "high"
            else:
                detected_format = "ARCHIVE"
                is_archive = True
                archive_kind = "gzip"
                confidence = "medium"
    elif (
        head.startswith(b"PK\x03\x04")
        or head.startswith(b"PK\x05\x06")
        or head.startswith(b"PK\x07\x08")
    ):
        magic_description = "ZIP archive"
        detected_format = "ARCHIVE"
        is_archive = True
        archive_kind = "zip"
        confidence = "high"
    elif head.startswith(b"BZh"):
        magic_description = "bzip2"
        compression = "bzip2"
        inner, error_kind = _decompress_probe(file_path, "bzip2")
        if error_kind is not None:
            corrupt_compression = True
            is_archive = True
            archive_kind = "bzip2"
            notes.append(f"bzip2 decompression probe failed: {error_kind}")
        else:
            inner_format, inner_note = sniff_content(inner)
            notes.append(inner_note)
            if inner_format == "ARCHIVE":
                detected_format = "ARCHIVE"
                content_format = "ARCHIVE"
                is_archive = True
                archive_kind = "tar"
                confidence = "high"
            elif inner_format in SUPPORTED_FORMATS:
                detected_format = inner_format
                content_format = inner_format
                confidence = "high"
            else:
                detected_format = "ARCHIVE"
                is_archive = True
                archive_kind = "bzip2"
                confidence = "medium"
    elif head.startswith(b"\xfd7zXZ\x00"):
        magic_description = "xz"
        compression = "xz"
        inner, error_kind = _decompress_probe(file_path, "xz")
        if error_kind is not None:
            corrupt_compression = True
            is_archive = True
            archive_kind = "xz"
            notes.append(f"xz decompression probe failed: {error_kind}")
        else:
            inner_format, inner_note = sniff_content(inner)
            notes.append(inner_note)
            if inner_format == "ARCHIVE":
                detected_format = "ARCHIVE"
                content_format = "ARCHIVE"
                is_archive = True
                archive_kind = "tar"
                confidence = "high"
            elif inner_format in SUPPORTED_FORMATS:
                detected_format = inner_format
                content_format = inner_format
                confidence = "high"
            else:
                detected_format = "ARCHIVE"
                is_archive = True
                archive_kind = "xz"
                confidence = "medium"
    elif head.startswith(b"7z\xbc\xaf\x27\x1c") or head.startswith(b"Rar!\x1a\x07"):
        magic_description = "unsupported archive format"
        detected_format = "ARCHIVE"
        is_archive = True
        archive_kind = "unsupported"
        confidence = "medium"
        notes.append("archive format is not supported for bounded inspection")
    elif _looks_like_tar(head):
        magic_description = "tar archive"
        detected_format = "ARCHIVE"
        is_archive = True
        archive_kind = "tar"
        confidence = "high"
    elif head.startswith(b"BAM\x01"):
        magic_description = "uncompressed BAM magic"
        detected_format = "BAM"
        content_format = "BAM"
        confidence = "medium"
        notes.append("BAM is not BGZF-compressed as required by the format specification")
    else:
        sniffed, note = sniff_content(head)
        notes.append(note)
        if sniffed in SUPPORTED_FORMATS:
            magic_description = f"{sniffed} content clue"
            detected_format = sniffed
            content_format = sniffed
            confidence = "medium"
        else:
            magic_description = "no supported magic signature"
            detected_format = "UNKNOWN"
            content_format = None
            confidence = "low"

    extension_mismatch = False
    compression_mismatch = False
    if detected_format not in ("UNKNOWN", "ACTIVE_CONTENT"):
        if (ext_format == "ARCHIVE" and detected_format != "ARCHIVE") or (
            ext_format is not None and ext_format != "ARCHIVE" and ext_format != detected_format
        ):
            extension_mismatch = True
        if (
            ext_compression is not None
            and compression != ext_compression
            and not (ext_compression == "gzip" and compression == "bgzf")
        ):
            compression_mismatch = True
    if extension_mismatch:
        notes.append(f"extension suggests {ext_format} but content indicates {detected_format}")
    if compression_mismatch:
        notes.append(
            f"extension suggests {ext_compression} compression but content indicates "
            f"{compression or 'no compression'}"
        )

    return IdentificationResult(
        original_extension=normalized_ext,
        extension_format=ext_format,
        extension_compression=ext_compression,
        magic_description=magic_description,
        content_format=content_format,
        detected_format=detected_format,
        compression=compression,
        is_archive=is_archive,
        archive_kind=archive_kind,
        active_content_suspected=active_content,
        corrupt_compression=corrupt_compression,
        extension_mismatch=extension_mismatch,
        compression_mismatch=compression_mismatch,
        confidence=confidence,
        notes=notes,
    )
