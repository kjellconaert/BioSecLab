"""Tests for local release operations: backup/restore and sample policy loading."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import tarfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from bioseclab.admin import BackupError, create_backup
from bioseclab.cli import app as cli_app
from bioseclab.config import Settings
from bioseclab.modules.gate.policies import PolicyRegistry
from support import make_symlink_or_skip

ROOT = Path(__file__).resolve().parents[1]
VALID_FASTQ = ROOT / "tests" / "fixtures" / "sentinel" / "valid.fastq"
SAMPLE_POLICY_DIR = ROOT / "examples" / "policies"


def _env(data_dir: Path, database_path: Path) -> dict[str, str]:
    return {
        "BIOSECLAB_DATA_DIR": str(data_dir),
        "BIOSECLAB_DATABASE_URL": f"sqlite:///{database_path}",
        "BIOSECLAB_ENVIRONMENT": "test",
    }


def _json_output(output: str) -> dict[str, object]:
    start = output.find("{")
    end = output.rfind("}")
    assert start >= 0 and end > start, output
    payload: dict[str, object] = json.loads(output[start : end + 1])
    return payload


def _ingest(runner: CliRunner, env: dict[str, str]) -> dict[str, object]:
    result = runner.invoke(
        cli_app,
        ["artifact", "ingest", str(VALID_FASTQ), "--source", "release-ops-test"],
        env=env,
    )
    assert result.exit_code == 0, result.output
    return _json_output(result.output)


def test_sample_policy_loads_and_resolves() -> None:
    registry = PolicyRegistry(SAMPLE_POLICY_DIR)
    policies = registry.load_all()
    assert ("bioseclab-default", "1.0.0") in policies
    policy, source = registry.resolve("lab-standard@1.0.0")
    assert policy.policy_id == "lab-standard"
    assert policy.version == "1.0.0"
    assert source == "directory"
    latest, _ = registry.resolve("lab-standard")
    assert latest.version == "1.0.0"
    assert len(policy.rules) == 7
    assert policy.rules[0].mandatory is True


def test_backup_restore_roundtrip_preserves_data_and_excludes_transient(tmp_path: Path) -> None:
    runner = CliRunner()
    data_dir = tmp_path / "source-data"
    database_path = data_dir / "bioseclab.sqlite3"
    env = _env(data_dir, database_path)
    ingested = _ingest(runner, env)
    storage_key = str(ingested["storage_key"])
    sha256 = str(ingested["sha256"])

    (data_dir / "trust").mkdir(parents=True, exist_ok=True)
    trust_file = data_dir / "trust" / "signer.pem"
    trust_text = "-----BEGIN CERTIFICATE-----\nSYNTHETIC TEST VALUE\n-----END CERTIFICATE-----\n"
    trust_file.write_text(trust_text, encoding="utf-8")
    (data_dir / "report-bundles").mkdir(parents=True, exist_ok=True)
    (data_dir / "report-bundles" / "demo.json").write_text("{}", encoding="utf-8")
    (data_dir / "artifact-store" / "working" / "transient.txt").write_text(
        "transient", encoding="utf-8"
    )
    (data_dir / "artifact-store" / "quarantine" / ".incoming").mkdir(parents=True, exist_ok=True)
    (data_dir / "artifact-store" / "quarantine" / ".incoming" / "partial.tmp").write_text(
        "partial", encoding="utf-8"
    )
    (data_dir / "gate-workspaces").mkdir(parents=True, exist_ok=True)
    (data_dir / "gate-workspaces" / "scratch").write_text("scratch", encoding="utf-8")

    archive_path = tmp_path / "backups" / "bioseclab-backup.tar.gz"
    backup_result = runner.invoke(
        cli_app, ["admin", "backup", "--output", str(archive_path)], env=env
    )
    assert backup_result.exit_code == 0, backup_result.output
    backup_summary = _json_output(backup_result.output)
    assert archive_path.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(archive_path.stat().st_mode) == 0o600
    assert backup_summary["bioseclab_version"] == "0.1.0rc1"
    assert backup_summary["file_count"] >= 4

    with tarfile.open(archive_path, "r:gz") as archive:
        names = set(archive.getnames())
    assert "manifest.json" in names
    assert "database/bioseclab.sqlite3" in names
    assert f"data/artifact-store/quarantine/{storage_key}" in names
    assert "data/trust/signer.pem" in names
    assert not any("working" in name for name in names)
    assert not any(".incoming" in name for name in names)
    assert not any("gate-workspaces" in name for name in names)
    assert not any(name.startswith("data/bioseclab.sqlite3") for name in names)

    existing_result = runner.invoke(
        cli_app, ["admin", "backup", "--output", str(archive_path)], env=env
    )
    assert existing_result.exit_code == 1
    assert "BACKUP_OUTPUT_EXISTS" in existing_result.output

    restored_dir = tmp_path / "restored-data"
    restore_result = runner.invoke(
        cli_app,
        ["admin", "restore", str(archive_path), "--target-data-dir", str(restored_dir)],
        env=env,
    )
    assert restore_result.exit_code == 0, restore_result.output
    restore_summary = _json_output(restore_result.output)
    assert restore_summary["target_data_dir"] == str(restored_dir)
    assert restore_summary["file_count"] == backup_summary["file_count"]
    assert (restored_dir / "trust" / "signer.pem").read_text(encoding="utf-8") == trust_text
    assert not (restored_dir / "gate-workspaces").exists()
    restored_file = restored_dir / "artifact-store" / "quarantine" / storage_key
    assert hashlib.sha256(restored_file.read_bytes()).hexdigest() == sha256

    restored_env = _env(restored_dir, restored_dir / "bioseclab.sqlite3")
    list_result = runner.invoke(cli_app, ["artifact", "list"], env=restored_env)
    assert list_result.exit_code == 0, list_result.output
    list_text = list_result.output
    start = list_text.find("\n[")
    artifacts = json.loads(list_text[start + 1 :] if start >= 0 else list_text)
    assert len(artifacts) == 1
    assert artifacts[0]["artifact_id"] == ingested["artifact_id"]
    assert artifacts[0]["sha256"] == sha256

    second_restore = runner.invoke(
        cli_app,
        ["admin", "restore", str(archive_path), "--target-data-dir", str(restored_dir)],
        env=env,
    )
    assert second_restore.exit_code == 1
    assert "RESTORE_TARGET_NOT_EMPTY" in second_restore.output


def test_restore_rejects_tampering_traversal_symlinks_and_non_sqlite(tmp_path: Path) -> None:
    runner = CliRunner()
    data_dir = tmp_path / "source-data"
    database_path = data_dir / "bioseclab.sqlite3"
    env = _env(data_dir, database_path)
    _ingest(runner, env)
    archive_path = tmp_path / "backup.tar.gz"
    assert (
        runner.invoke(
            cli_app, ["admin", "backup", "--output", str(archive_path)], env=env
        ).exit_code
        == 0
    )

    tampered = tmp_path / "tampered.tar.gz"
    with tarfile.open(archive_path, "r:gz") as source, tarfile.open(tampered, "w:gz") as target:
        for member in source.getmembers():
            data = source.extractfile(member).read()  # type: ignore[union-attr]
            if member.name == "manifest.json":
                target.addfile(member, io.BytesIO(data))
            else:
                changed = data + b"!"
                info = tarfile.TarInfo(member.name)
                info.size = len(changed)
                info.mode = 0o600
                target.addfile(info, io.BytesIO(changed))
    tampered_result = runner.invoke(
        cli_app,
        ["admin", "restore", str(tampered), "--target-data-dir", str(tmp_path / "out-1")],
        env=env,
    )
    assert tampered_result.exit_code == 1
    assert "RESTORE_DIGEST_MISMATCH" in tampered_result.output

    traversal = tmp_path / "traversal.tar.gz"
    with tarfile.open(traversal, "w:gz") as archive:
        info = tarfile.TarInfo("../escape.txt")
        info.size = 1
        archive.addfile(info, io.BytesIO(b"x"))
    traversal_result = runner.invoke(
        cli_app,
        [
            "admin",
            "restore",
            str(traversal),
            "--target-data-dir",
            str(tmp_path / "out-2"),
        ],
        env=env,
    )
    assert traversal_result.exit_code == 1
    assert "RESTORE_UNSAFE_PATH" in traversal_result.output
    assert not (tmp_path / "escape.txt").exists()

    symlink_archive = tmp_path / "symlink.tar.gz"
    with tarfile.open(symlink_archive, "w:gz") as archive:
        info = tarfile.TarInfo("data/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        archive.addfile(info)
    symlink_result = runner.invoke(
        cli_app,
        [
            "admin",
            "restore",
            str(symlink_archive),
            "--target-data-dir",
            str(tmp_path / "out-3"),
        ],
        env=env,
    )
    assert symlink_result.exit_code == 1
    assert "RESTORE_UNSUPPORTED_MEMBER" in symlink_result.output
    assert not (tmp_path / "out-3").exists()

    with pytest.raises(BackupError) as exc_info:
        create_backup(
            Settings(_env_file=None, database_url="postgresql://user@localhost/bioseclab"),
            tmp_path / "pg-backup.tar.gz",
        )
    assert exc_info.value.code == "BACKUP_UNSUPPORTED_DATABASE"


def test_backup_refuses_symlinks_in_data_dir(tmp_path: Path) -> None:
    settings = Settings(
        _env_file=None,
        data_dir=tmp_path / "data",
        database_url=f"sqlite:///{tmp_path / 'data' / 'bioseclab.sqlite3'}",
    )
    settings.ensure_data_dir()
    (settings.data_dir / "bioseclab.sqlite3").write_bytes(b"")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    make_symlink_or_skip(outside, settings.data_dir / "link.txt")
    with pytest.raises(BackupError) as exc_info:
        create_backup(settings, tmp_path / "backup.tar.gz")
    assert exc_info.value.code == "BACKUP_SYMLINK_FOUND"
    assert not (tmp_path / "backup.tar.gz").exists()


def test_backup_refuses_missing_database(tmp_path: Path) -> None:
    settings = Settings(
        _env_file=None,
        data_dir=tmp_path / "data",
        database_url=f"sqlite:///{tmp_path / 'data' / 'bioseclab.sqlite3'}",
    )
    settings.ensure_data_dir()
    with pytest.raises(BackupError) as exc_info:
        create_backup(settings, tmp_path / "backup.tar.gz")
    assert exc_info.value.code == "BACKUP_DATABASE_MISSING"
    os.chmod(settings.data_dir, 0o700)
