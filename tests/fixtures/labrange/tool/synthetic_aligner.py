#!/usr/bin/env python3
"""SYNTHETIC DATA ONLY: LabRange toy aligner used by Chaos Lab tests.

It counts synthetic FASTQ-like records and returns deterministic JSON. It performs no
alignment, biological analysis, network access, or real data processing.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

TOOL_VERSION = "1.0.0"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("ERROR: synthetic_aligner requires one synthetic FASTQ path", file=sys.stderr)
        return 2
    path = Path(argv[1])
    if path.is_symlink() or not path.is_file():
        print("ERROR: synthetic FASTQ input is unavailable", file=sys.stderr)
        return 2
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    records_seen = sum(1 for line in lines if line.startswith("@"))
    print(
        json.dumps(
            {
                "synthetic": True,
                "tool": "synthetic_aligner",
                "version": TOOL_VERSION,
                "records_seen": records_seen,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
