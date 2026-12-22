"""Deterministic LabRange synthetic fixture generator.

The generator uses fixed seeds, writes no timestamps, and creates only tiny synthetic files
suitable for CI. It copies the example pipeline, toy aligner, and Nextflow workflow from
``examples/labrange`` and computes expected outputs by running the example pipeline with an
explicit argument array on disposable temporary inputs.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from bioseclab.modules.labrange.models import (
    CLEANUP_POLICY,
    DEFAULT_LABRANGE_SEED,
    LABRANGE_NOTICE,
    LABRANGE_VERSION,
    FixtureEntry,
    LabRangeCatalogue,
)

CATALOGUE_ID = "labrange-synthetic-v1"
GENERATOR_NAME = "labrange-generator/1.0.0"
SAMPLE_IDS = tuple(f"SYN-{index:03d}" for index in range(1, 7))
READS_PER_SAMPLE = 4
READ_LENGTH = 32
REFERENCE_LENGTH = 120
STANDARD_INPUT_FILES = (
    "reads.fastq",
    "sample_sheet.csv",
    "metadata.json",
    "reference.fasta",
    "stage1.json",
    "tool/synthetic_aligner.py",
)
PIPELINE_FIXTURE = "pipeline/synthetic_pipeline.py"


def default_examples_root() -> Path:
    return Path(__file__).resolve().parents[5] / "examples" / "labrange"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _read_example(examples_root: Path, name: str) -> bytes:
    path = examples_root / name
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError(f"Required LabRange example source is missing: {name}")
    return path.read_bytes()


def _generate_reads(seed: int) -> tuple[str, dict[str, Any]]:
    rng = random.Random(seed)
    lines: list[str] = []
    read_count = 0
    total_bases = 0
    gc_count = 0
    quality_sum = 0
    for sample_id in SAMPLE_IDS:
        for read_index in range(1, READS_PER_SAMPLE + 1):
            sequence = "".join(rng.choices("ACGT", k=READ_LENGTH))
            quality = "I" * READ_LENGTH
            lines.extend([f"@{sample_id}.r{read_index}", sequence, "+", quality])
            read_count += 1
            total_bases += len(sequence)
            gc_count += sequence.count("G") + sequence.count("C")
            quality_sum += sum(ord(character) - 33 for character in quality)
    metrics = {
        "read_count": read_count,
        "total_bases": total_bases,
        "gc_fraction": round(gc_count / total_bases, 6),
        "mean_quality": round(quality_sum / total_bases, 3),
    }
    return "\n".join(lines) + "\n", metrics


def _generate_reference(seed: int) -> str:
    rng = random.Random(seed + 1)
    sequence = "".join(rng.choices("ACGT", k=REFERENCE_LENGTH))
    lines = [sequence[index : index + 60] for index in range(0, len(sequence), 60)]
    header = f">SYNTHETIC_REFERENCE_LABRANGE length={REFERENCE_LENGTH}"
    return "\n".join([header, *lines]) + "\n"


def _generate_sample_sheet(rows: list[dict[str, str]] | None = None) -> str:
    buffer = io.StringIO()
    fieldnames = ["sample_id", "assay", "panel", "synthetic"]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    for row in rows or []:
        writer.writerow(row)
    return buffer.getvalue()


def _default_sample_rows() -> list[dict[str, str]]:
    assays = ("SYNTHETIC-ASSAY-A", "SYNTHETIC-ASSAY-A", "SYNTHETIC-ASSAY-B")
    return [
        {
            "sample_id": sample_id,
            "assay": assays[(index // 2) % len(assays)],
            "panel": "SYNTHETIC-PANEL-A",
            "synthetic": "true",
        }
        for index, sample_id in enumerate(SAMPLE_IDS)
    ]


def _expected_aligner_output() -> str:
    return _canonical_json(
        {
            "synthetic": True,
            "tool": "synthetic_aligner",
            "version": "1.0.0",
            "records_seen": len(SAMPLE_IDS) * READS_PER_SAMPLE,
        }
    )


def _run_pipeline_for_expected(root: Path) -> tuple[bytes, bytes]:
    pipeline = root / PIPELINE_FIXTURE
    with tempfile.TemporaryDirectory(prefix="labrange-generate-") as raw_temp:
        temp = Path(raw_temp)
        inputs = temp / "inputs"
        work = temp / "work"
        inputs.mkdir(mode=0o700)
        work.mkdir(mode=0o700)
        for relative in STANDARD_INPUT_FILES:
            source = root / relative
            target_name = Path(relative).name
            (inputs / target_name).write_bytes(source.read_bytes())
        completed = subprocess.run(
            [
                sys.executable,
                "-I",
                str(pipeline),
                "--input-dir",
                str(inputs),
                "--work-dir",
                str(work),
                "--memory-mb",
                "128",
                "--cpu-count",
                "1",
                "--cancel-window-ms",
                "0",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            shell=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                "LabRange example pipeline failed while generating expected outputs: "
                + completed.stderr.strip()[:500]
            )
        summary = (work / "summary.json").read_bytes()
        metrics = (work / "metrics.tsv").read_bytes()
        return summary, metrics


def _artifact_details(relative: str, seed: int) -> tuple[str, str, str, str]:
    """Return classification, fixture_kind, intended_test, expected_result."""
    if relative == "pipeline/synthetic_pipeline.py":
        return (
            "known_good",
            "pipeline",
            "Chaos Lab baseline/fault/recovery runs on synthetic data.",
            "Known-good pipeline exits 0 and writes deterministic summary.json and metrics.tsv.",
        )
    if relative == "tool/synthetic_aligner.py":
        return (
            "known_good",
            "tool",
            "Toy aligner availability and record-count check in Chaos Lab.",
            "Tool prints deterministic JSON with records_seen matching synthetic FASTQ records.",
        )
    if relative == "reads.fastq":
        return (
            "known_good",
            "reads",
            "Sentinel FASTQ structure checks, intake, and Chaos Lab baseline input.",
            "Structurally valid synthetic FASTQ with 24 records and one consistent record length.",
        )
    if relative == "sample_sheet.csv":
        return (
            "known_good",
            "sample_sheet",
            "Fake sample-sheet parsing and fixture identity checks.",
            "CSV parses with six fake SYN-* sample IDs and synthetic=true.",
        )
    if relative == "metadata.json":
        return (
            "known_good",
            "metadata",
            "Non-sensitive synthetic metadata baseline for LabRange and Chaos Lab.",
            "JSON declares synthetic=true and a synthetic panel label.",
        )
    if relative == "reference.fasta":
        return (
            "known_good",
            "reference",
            "Synthetic reference presence, digest, and FASTA-like structure checks.",
            "Valid synthetic FASTA-like record with a fixed 120-base sequence.",
        )
    if relative == "stage1.json":
        return (
            "known_good",
            "intermediate",
            "Known-good synthetic intermediate copy validated by the example pipeline.",
            "Counts and digests match reads.fastq, reference.fasta, and sample_sheet.csv.",
        )
    if relative == "expected/summary.json":
        return (
            "known_good",
            "expected_output",
            "Expected deterministic summary for the known-good synthetic pipeline run.",
            "Summary JSON includes synthetic=true, fixed metrics, input digests, and no "
            "timestamps.",
        )
    if relative == "expected/metrics.tsv":
        return (
            "known_good",
            "expected_output",
            "Expected deterministic scientific summary metrics for comparison.",
            "TSV has stable metric names and values matching expected/summary.json.",
        )
    if relative == "faults/reads_truncated.fastq":
        return (
            "labelled_fault",
            "fault_variant",
            "Truncated input copy test for Sentinel and Chaos Lab.",
            "FASTQ parser reports incomplete or invalid records; pipeline exits nonzero with no "
            "outputs.",
        )
    if relative == "faults/metadata_altered.json":
        return (
            "labelled_fault",
            "fault_variant",
            "Altered non-sensitive synthetic metadata comparison.",
            "Pipeline completes but panel metric and output/log hashes differ from baseline.",
        )
    if relative == "faults/stage1_corrupt.json":
        return (
            "labelled_fault",
            "fault_variant",
            "Corrupted intermediate copy test.",
            "Pipeline exits nonzero with INTERMEDIATE_MISMATCH and no outputs.",
        )
    if relative == "faults/sample_sheet_alt_metadata.csv":
        return (
            "labelled_fault",
            "fault_variant",
            "Altered non-sensitive sample-sheet metadata variant for Sentinel/Gate tests.",
            "CSV remains parseable but metadata differs from the known-good sample sheet.",
        )
    if relative == "faults/missing_input.txt":
        return (
            "labelled_fault",
            "fault_marker",
            "Description marker for the missing declared input fault.",
            "Pipeline exits nonzero with MISSING_INPUT and no outputs.",
        )
    if relative == "faults/reference_unavailable.txt":
        return (
            "labelled_fault",
            "fault_marker",
            "Description marker for the unavailable test reference fault.",
            "Pipeline exits nonzero with MISSING_REFERENCE and no outputs.",
        )
    if relative == "faults/tool_unavailable.txt":
        return (
            "labelled_fault",
            "fault_marker",
            "Description marker for the unavailable synthetic tool fault.",
            "Pipeline exits nonzero with TOOL_UNAVAILABLE and no outputs.",
        )
    if relative.startswith("workflow/"):
        return (
            "known_good",
            "workflow",
            "Tiny Nextflow workflow fixture using synthetic data only.",
            "Workflow source is readable and documented; it is not executed by BioSecLab.",
        )
    if relative == "workflow_run/run-metadata.json":
        return (
            "known_good",
            "workflow_run_metadata",
            "Read-only Workflow Assurance import of a synthetic completed run.",
            "Import records workflow, task, tool, reference, and input/output digests with gaps "
            "visible.",
        )
    if relative.startswith("workflow_run/"):
        return (
            "known_good",
            "workflow_run_artifact",
            "Completed synthetic workflow-run evidence fixture.",
            "Read-only import treats the file as untrusted data and never executes it.",
        )
    return (
        "known_good",
        "synthetic_fixture",
        "Reusable synthetic LabRange fixture.",
        "File matches its manifest digest and is clearly labelled synthetic.",
    )


def _generation_method(relative: str, seed: int) -> str:
    if (
        relative.startswith("pipeline/")
        or relative.startswith("tool/")
        or relative.startswith("workflow/")
    ):
        return f"Copied verbatim from examples/labrange by {GENERATOR_NAME}."
    if relative == "reads.fastq":
        return (
            f"random.Random({seed}) generated {len(SAMPLE_IDS) * READS_PER_SAMPLE} fake "
            f"ACGT records of length {READ_LENGTH} for samples SYN-001..SYN-006 with fixed quality."
        )
    if relative == "reference.fasta":
        return (
            f"random.Random({seed + 1}) generated a fixed {REFERENCE_LENGTH}-base synthetic "
            "ACGT reference-like sequence."
        )
    if relative == "sample_sheet.csv":
        return f"Fixed CSV rows for fake sample IDs SYN-001..SYN-006 written by {GENERATOR_NAME}."
    if relative == "metadata.json":
        return f"Fixed non-sensitive synthetic metadata mapping written by {GENERATOR_NAME}."
    if relative == "stage1.json":
        return (
            "Computed from synthetic reads.fastq, reference.fasta, and sample_sheet.csv with "
            "fixed rounding and SHA-256 digests."
        )
    if relative.startswith("expected/"):
        return (
            "Produced by running pipeline/synthetic_pipeline.py on known-good disposable inputs "
            "with explicit arguments; outputs contain no timestamps."
        )
    if relative == "faults/reads_truncated.fastq":
        return (
            "Known-good reads.fastq copied with the last 41 bytes removed as a labelled fault "
            "variant."
        )
    if relative == "faults/metadata_altered.json":
        return "metadata.json with only the non-sensitive synthetic panel label altered."
    if relative == "faults/stage1_corrupt.json":
        return (
            "Fixed corrupted intermediate JSON marker representing a labelled data-integrity fault."
        )
    if relative == "faults/sample_sheet_alt_metadata.csv":
        return "Known-good sample sheet with one non-sensitive assay/panel label altered."
    if relative.startswith("faults/"):
        return f"Static labelled fault-variant description generated by {GENERATOR_NAME}."
    if relative.startswith("workflow_run/"):
        return (
            "Built from fixed LabRange inputs, expected summary, workflow examples, and fixed "
            "run metadata with no execution of Nextflow."
        )
    return f"Generated deterministically by {GENERATOR_NAME} with seed {seed}."


def generate_labrange_fixtures(
    output_root: Path,
    *,
    seed: int = DEFAULT_LABRANGE_SEED,
    examples_root: Path | None = None,
) -> LabRangeCatalogue:
    """Write a deterministic synthetic fixture catalogue and return its manifest model."""
    if seed < 0:
        raise ValueError("seed must be non-negative")
    root = Path(output_root).expanduser().resolve()
    examples = (
        Path(examples_root).expanduser().resolve()
        if examples_root is not None
        else default_examples_root()
    )
    root.mkdir(parents=True, exist_ok=True, mode=0o700)

    pipeline_bytes = _read_example(examples, "synthetic_pipeline.py")
    tool_bytes = _read_example(examples, "synthetic_aligner.py")
    main_nf_bytes = _read_example(examples, "main.nf")
    nextflow_config_bytes = _read_example(examples, "nextflow.config")

    _write_bytes(root / PIPELINE_FIXTURE, pipeline_bytes)
    _write_bytes(root / "tool" / "synthetic_aligner.py", tool_bytes)
    _write_bytes(root / "workflow" / "main.nf", main_nf_bytes)
    _write_bytes(root / "workflow" / "nextflow.config", nextflow_config_bytes)

    reads_text, reads_metrics = _generate_reads(seed)
    reference_text = _generate_reference(seed)
    sample_rows = _default_sample_rows()
    sample_text = _generate_sample_sheet(sample_rows)
    metadata = {
        "synthetic": True,
        "notice": "SYNTHETIC METADATA ONLY - fake sample panel for tests.",
        "assay": "SYNTHETIC-ASSAY-A",
        "panel": "SYNTHETIC-PANEL-A",
        "reference_id": "SYN-REF-001",
    }
    reads_bytes = reads_text.encode("utf-8")
    reference_bytes = reference_text.encode("utf-8")
    metadata_bytes = _canonical_json(metadata).encode("utf-8")
    stage1 = {
        "synthetic": True,
        "notice": "SYNTHETIC INTERMEDIATE ONLY - computed from fixed LabRange inputs.",
        **reads_metrics,
        "sample_count": len(SAMPLE_IDS),
        "reads_sha256": _sha256(reads_bytes),
        "reference_sha256": _sha256(reference_bytes),
    }
    stage1_bytes = _canonical_json(stage1).encode("utf-8")

    _write_bytes(root / "reads.fastq", reads_bytes)
    _write_bytes(root / "reference.fasta", reference_bytes)
    _write_text(root / "sample_sheet.csv", sample_text)
    _write_bytes(root / "metadata.json", metadata_bytes)
    _write_bytes(root / "stage1.json", stage1_bytes)

    expected_summary, expected_metrics = _run_pipeline_for_expected(root)
    _write_bytes(root / "expected" / "summary.json", expected_summary)
    _write_bytes(root / "expected" / "metrics.tsv", expected_metrics)

    altered_metadata = dict(metadata)
    altered_metadata["panel"] = "SYNTHETIC-PANEL-ALTERED"
    altered_metadata["alteration"] = "labelled-fault-variant"
    _write_bytes(
        root / "faults" / "metadata_altered.json", _canonical_json(altered_metadata).encode("utf-8")
    )
    _write_bytes(root / "faults" / "reads_truncated.fastq", reads_bytes[:-41])
    corrupted_stage1 = {
        "synthetic": True,
        "corrupted": True,
        "notice": "LABELLED FAULT VARIANT - corrupted synthetic intermediate copy.",
        "read_count": 0,
        "reads_sha256": "0" * 64,
    }
    _write_bytes(
        root / "faults" / "stage1_corrupt.json", _canonical_json(corrupted_stage1).encode("utf-8")
    )
    altered_rows = [dict(row) for row in sample_rows]
    altered_rows[-1]["assay"] = "SYNTHETIC-ASSAY-ALTERED"
    altered_rows[-1]["panel"] = "SYNTHETIC-PANEL-ALTERED"
    _write_text(
        root / "faults" / "sample_sheet_alt_metadata.csv", _generate_sample_sheet(altered_rows)
    )
    _write_text(
        root / "faults" / "missing_input.txt",
        "LABELLED SYNTHETIC FAULT VARIANT\n"
        "Fault: missing declared input.\n"
        "Action: withhold reads.fastq from a disposable copy.\n"
        "Expected observation: nonzero exit with MISSING_INPUT and no outputs.\n"
        "Cleanup: delete the disposable workspace; never edit the fixture catalogue.\n",
    )
    _write_text(
        root / "faults" / "reference_unavailable.txt",
        "LABELLED SYNTHETIC FAULT VARIANT\n"
        "Fault: unavailable test reference.\n"
        "Action: withhold reference.fasta from a disposable copy.\n"
        "Expected observation: nonzero exit with MISSING_REFERENCE and no outputs.\n"
        "Cleanup: delete the disposable workspace; never edit the fixture catalogue.\n",
    )
    _write_text(
        root / "faults" / "tool_unavailable.txt",
        "LABELLED SYNTHETIC FAULT VARIANT\n"
        "Fault: synthetic aligner tool unavailable in the isolated execution environment.\n"
        "Action: withhold synthetic_aligner.py from a disposable copy.\n"
        "Expected observation: nonzero exit with TOOL_UNAVAILABLE and no outputs.\n"
        "Cleanup: delete the disposable workspace; never edit the fixture catalogue.\n",
    )

    workflow_run = root / "workflow_run"
    _write_bytes(workflow_run / "main.nf", main_nf_bytes)
    _write_bytes(workflow_run / "nextflow.config", nextflow_config_bytes)
    _write_bytes(workflow_run / "inputs" / "reads.fastq", reads_bytes)
    _write_bytes(workflow_run / "references" / "reference.fasta", reference_bytes)
    _write_bytes(workflow_run / "outputs" / "summary.json", expected_summary)
    _write_text(
        workflow_run / "pipeline_info" / "software_versions.yml",
        "# SYNTHETIC DATA ONLY - LabRange software versions fixture.\nsynthetic_aligner: 1.0.0\n",
    )
    run_metadata = {
        "synthetic": True,
        "notice": "SYNTHETIC WORKFLOW RUN METADATA ONLY - not a real analysis record.",
        "platform": "nextflow",
        "workflow_name": "bioseclab-labrange-synthetic",
        "source_revision": f"labrange-synthetic-v{LABRANGE_VERSION}",
        "exit_status": 0,
        "started_at": "2026-12-20T00:00:00Z",
        "completed_at": "2026-12-20T00:01:00Z",
        "params": {
            "reads": "inputs/reads.fastq",
            "panel": "SYNTHETIC-PANEL-A",
            "synthetic": True,
        },
        "config": {
            "synthetic": True,
            "workflow": "labrange-nextflow-demo",
            "docker_enabled": False,
        },
        "tools": {"synthetic_aligner": "1.0.0"},
        "references": [
            {
                "name": "reference.fasta",
                "path": "references/reference.fasta",
                "sha256": _sha256(reference_bytes),
            }
        ],
        "tasks": [
            {
                "task_id": "labrange_summary",
                "name": "LABRANGE_SUMMARY",
                "status": "COMPLETED",
                "exit_status": 0,
                "tool": "synthetic_aligner",
                "inputs": ["inputs/reads.fastq"],
                "outputs": ["outputs/summary.json"],
            }
        ],
    }
    _write_bytes(workflow_run / "run-metadata.json", _canonical_json(run_metadata).encode("utf-8"))

    fixture_entries: list[FixtureEntry] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(root).as_posix()
        if relative in {"manifest.json", "README.md", "generate_fixtures.py"}:
            continue
        if "__pycache__" in relative.split("/"):
            continue
        data = path.read_bytes()
        classification, kind, intended, expected = _artifact_details(relative, seed)
        fixture_entries.append(
            FixtureEntry(
                path=relative,
                sha256=_sha256(data),
                size_bytes=len(data),
                classification=classification,
                fixture_kind=kind,
                generation_method=_generation_method(relative, seed),
                intended_test=intended,
                expected_result=expected,
                cleanup_policy=CLEANUP_POLICY,
            )
        )
    catalogue = LabRangeCatalogue(
        catalogue_id=CATALOGUE_ID,
        version=LABRANGE_VERSION,
        seed=seed,
        notice=LABRANGE_NOTICE,
        generated_by=GENERATOR_NAME,
        fixtures=fixture_entries,
    )
    _write_text(root / "manifest.json", _canonical_json(catalogue.model_dump(mode="json")))
    return catalogue


def copy_catalogue(src_root: Path, dst_root: Path) -> None:
    """Copy a verified catalogue to a new directory for disposable use."""
    source = Path(src_root).resolve()
    destination = Path(dst_root).resolve()
    if destination.exists():
        raise FileExistsError(f"Destination already exists: {destination}")
    shutil.copytree(source, destination, symlinks=False)
