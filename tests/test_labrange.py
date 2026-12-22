from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from bioseclab.cli import app as cli_app
from bioseclab.modules.labrange import (
    CATALOGUE_ID,
    DEFAULT_LABRANGE_SEED,
    LABRANGE_VERSION,
    LabRangeCatalogueError,
    LabRangeService,
    generate_labrange_fixtures,
    load_catalogue,
    verify_catalogue,
)

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "labrange"


def _digest_tree(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            relative = path.relative_to(root).as_posix()
            digests[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def test_labrange_catalogue_is_synthetic_complete_and_verified() -> None:
    service = LabRangeService(FIXTURES)
    catalogue = service.get_catalogue()
    report = service.verify()

    assert report.valid is True
    assert report.errors == []
    assert report.catalogue_id == CATALOGUE_ID
    assert report.catalogue_version == LABRANGE_VERSION
    assert report.seed == DEFAULT_LABRANGE_SEED
    assert report.fixture_count == len(catalogue.fixtures) == 25
    assert catalogue.synthetic is True
    assert "SYNTHETIC" in catalogue.notice.upper()

    paths = {entry.path for entry in catalogue.fixtures}
    assert {
        "reads.fastq",
        "sample_sheet.csv",
        "reference.fasta",
        "metadata.json",
        "stage1.json",
        "expected/summary.json",
        "expected/metrics.tsv",
        "faults/reads_truncated.fastq",
        "workflow/main.nf",
        "workflow/nextflow.config",
        "workflow_run/run-metadata.json",
    }.issubset(paths)
    assert {entry.classification for entry in catalogue.fixtures} == {
        "known_good",
        "labelled_fault",
    }
    for entry in catalogue.fixtures:
        assert entry.synthetic is True
        assert len(entry.sha256) == 64
        assert entry.size_bytes > 0
        assert entry.generation_method.strip()
        assert entry.intended_test.strip()
        assert entry.expected_result.strip()
        assert "disposable" in entry.cleanup_policy.lower()
        assert report.verified_digests[entry.path] == entry.sha256

    sample_sheet = (FIXTURES / "sample_sheet.csv").read_text(encoding="utf-8")
    assert "SYN-001" in sample_sheet
    assert "SYN-006" in sample_sheet
    assert "SYNTHETIC" in sample_sheet.upper()
    reads = (FIXTURES / "reads.fastq").read_text(encoding="utf-8")
    assert reads.startswith("@SYN-")
    assert "@SYN-006." in reads
    workflow_text = (FIXTURES / "workflow" / "main.nf").read_text(encoding="utf-8")
    assert "synthetic" in workflow_text.lower() or "SYNTHETIC" in workflow_text
    nextflow_config = (FIXTURES / "workflow" / "nextflow.config").read_text(encoding="utf-8")
    assert "synthetic" in nextflow_config.lower() or "SYNTHETIC" in nextflow_config
    expected_summary = json.loads((FIXTURES / "expected" / "summary.json").read_text("utf-8"))
    assert expected_summary["synthetic"] is True


def test_labrange_fixed_seed_regeneration_is_byte_repeatable(tmp_path: Path) -> None:
    original_digests = _digest_tree(FIXTURES)
    manifest_before = (FIXTURES / "manifest.json").read_bytes()

    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    first = generate_labrange_fixtures(first_dir, seed=DEFAULT_LABRANGE_SEED)
    second = generate_labrange_fixtures(second_dir, seed=DEFAULT_LABRANGE_SEED)

    assert first.seed == second.seed == DEFAULT_LABRANGE_SEED
    assert (first_dir / "manifest.json").read_bytes() == (FIXTURES / "manifest.json").read_bytes()
    assert _digest_tree(first_dir) == _digest_tree(second_dir)
    verify = verify_catalogue(first_dir)
    assert verify.valid is True
    assert verify.errors == []
    assert verify.verified_digests == verify_catalogue(FIXTURES).verified_digests
    assert _digest_tree(FIXTURES) == original_digests
    assert (FIXTURES / "manifest.json").read_bytes() == manifest_before


def test_labrange_verification_detects_tamper_missing_and_unlisted_files(tmp_path: Path) -> None:
    clone = tmp_path / "labrange"
    shutil.copytree(FIXTURES, clone)
    reads_path = clone / "reads.fastq"
    reads_path.write_bytes(reads_path.read_bytes() + b"extra synthetic tamper bytes\n")
    (clone / "unexpected.txt").write_text("unlisted synthetic file\n", encoding="utf-8")
    (clone / "reference.fasta").unlink()

    report = verify_catalogue(clone)
    assert report.valid is False
    joined = "\n".join(report.errors)
    assert "reads.fastq: size does not match the manifest" in joined
    assert "reads.fastq: SHA-256 digest does not match the manifest" in joined
    assert "unexpected.txt: file is not listed in the manifest" in joined
    assert "reference.fasta: fixture file is missing" in joined

    missing_dir = tmp_path / "missing"
    missing_dir.mkdir()
    with pytest.raises(LabRangeCatalogueError):
        load_catalogue(missing_dir)
    missing_report = verify_catalogue(missing_dir)
    assert missing_report.valid is False
    assert missing_report.errors


def test_labrange_cli_verify_catalogue_and_generate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "cli-data"
    monkeypatch.setenv("BIOSECLAB_DATA_DIR", str(data_dir))
    monkeypatch.setenv("BIOSECLAB_DATABASE_URL", f"sqlite:///{data_dir / 'bioseclab.sqlite3'}")
    runner = CliRunner()

    verified = runner.invoke(cli_app, ["labrange", "verify"])
    assert verified.exit_code == 0, verified.output
    payload = json.loads(verified.stdout)
    assert payload["valid"] is True
    assert payload["fixture_count"] == 25

    catalogue = runner.invoke(cli_app, ["labrange", "catalogue"])
    assert catalogue.exit_code == 0, catalogue.output
    catalogue_payload = json.loads(catalogue.stdout)
    assert catalogue_payload["catalogue_id"] == CATALOGUE_ID
    assert len(catalogue_payload["fixtures"]) == 25
    assert catalogue_payload["synthetic"] is True

    output = tmp_path / "generated"
    generated = runner.invoke(cli_app, ["labrange", "generate", "--output", str(output)])
    assert generated.exit_code == 0, generated.output
    generated_payload = json.loads(generated.stdout)
    assert generated_payload["synthetic"] is True
    assert generated_payload["verified"] is True
    assert generated_payload["fixture_count"] == 25
    assert verify_catalogue(output).valid is True

    broken = tmp_path / "broken"
    shutil.copytree(output, broken)
    (broken / "reads.fastq").write_text("corrupt synthetic copy\n", encoding="utf-8")
    monkeypatch.setenv("BIOSECLAB_LABRANGE_FIXTURE_DIR", str(broken))
    tampered = runner.invoke(cli_app, ["labrange", "verify"])
    assert tampered.exit_code == 1
    assert json.loads(tampered.stdout)["valid"] is False
    missing_manifest_dir = tmp_path / "no-manifest"
    missing_manifest_dir.mkdir()
    monkeypatch.setenv("BIOSECLAB_LABRANGE_FIXTURE_DIR", str(missing_manifest_dir))
    failed = runner.invoke(cli_app, ["labrange", "verify"])
    assert failed.exit_code == 1
    failed_payload = json.loads(failed.stdout)
    assert failed_payload["valid"] is False
