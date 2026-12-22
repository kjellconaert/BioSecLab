"""Deterministic generator for synthetic Sentinel binary fixtures."""

from __future__ import annotations

import gzip
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EOF_MARKER = bytes.fromhex("1f8b08040000000000ff0600424302001b0003000000000000000000")


def bgzf_block(payload: bytes) -> bytes:
    compressor = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    compressed = compressor.compress(payload) + compressor.flush()
    total_size = 18 + len(compressed) + 8
    header = (
        b"\x1f\x8b\x08\x04"
        + b"\x00\x00\x00\x00"
        + b"\x00\xff"
        + struct.pack("<H", 6)
        + b"BC"
        + struct.pack("<H", 2)
        + struct.pack("<H", total_size - 1)
    )
    trailer = struct.pack("<II", zlib.crc32(payload) & 0xFFFFFFFF, len(payload))
    return header + compressed + trailer


def bgzf_compress(payload: bytes) -> bytes:
    blocks = [
        bgzf_block(payload[index : index + 60_000]) for index in range(0, len(payload), 60_000)
    ]
    return b"".join(blocks) + EOF_MARKER


def raw_bam(*, truncate_record: bool = False) -> bytes:
    header_text = b"@HD\tVN:1.6\tSO:coordinate\n@SQ\tSN:chr1\tLN:1000\n"
    ref_name = b"chr1\x00"
    header = (
        b"BAM\x01"
        + struct.pack("<i", len(header_text))
        + header_text
        + struct.pack("<i", 1)
        + struct.pack("<i", len(ref_name))
        + ref_name
        + struct.pack("<i", 1000)
    )
    read_name = b"read1\x00"
    sequence = "ACGTN"
    seq_codes = {"A": 1, "C": 2, "G": 4, "T": 8, "N": 15}
    packed = bytearray()
    codes = [seq_codes[base] for base in sequence]
    for index in range(0, len(codes), 2):
        high = codes[index]
        low = codes[index + 1] if index + 1 < len(codes) else 0
        packed.append((high << 4) | low)
    cigar = struct.pack("<I", (5 << 4) | 0)  # 5M
    qual = bytes([40]) * len(sequence)
    body = (
        struct.pack(
            "<iiBBHHHiiii",
            0,  # refID
            10,  # pos
            len(read_name),
            60,  # mapq
            4681,  # bin
            1,  # n_cigar_op
            0,  # flag
            len(sequence),
            -1,  # next_refID
            -1,  # next_pos
            0,  # tlen
        )
        + read_name
        + cigar
        + bytes(packed)
        + qual
    )
    record = struct.pack("<i", len(body)) + body
    if truncate_record:
        record = record[:20]
    return header + record


def write_binary_fixtures() -> None:
    valid_raw = raw_bam()
    (ROOT / "valid.bam").write_bytes(bgzf_compress(valid_raw))
    (ROOT / "truncated.bam").write_bytes(bgzf_compress(raw_bam(truncate_record=True)))
    (ROOT / "missing_eof.bam").write_bytes(bgzf_compress(valid_raw)[: -len(EOF_MARKER)])
    (ROOT / "invalid_magic.bam").write_bytes(bgzf_compress(b"BAM\x02" + b"\x00" * 32))

    fastq = (ROOT / "valid.fastq").read_bytes()
    (ROOT / "gzip_valid.fastq.gz").write_bytes(gzip.compress(fastq, mtime=0))
    vcf = (ROOT / "valid.vcf").read_bytes()
    (ROOT / "gzip_valid.vcf.gz").write_bytes(gzip.compress(vcf, mtime=0))
    compressed = gzip.compress(fastq, mtime=0)
    (ROOT / "gzip_truncated.fastq.gz").write_bytes(compressed[:-12])


if __name__ == "__main__":
    write_binary_fixtures()
