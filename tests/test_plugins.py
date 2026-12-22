from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from bioseclab.domain import PluginDescriptor, PluginTrustLevel
from bioseclab.plugins import (
    MAX_MANIFEST_BYTES,
    PluginConflictError,
    PluginManifestError,
    PluginPermissionExpansionError,
    PluginRegistrationError,
    PluginRegistry,
    UnsupportedPluginContractError,
)

SHA = "b" * 64
EXAMPLE_MANIFEST = Path(__file__).resolve().parents[1] / "docs" / "plugins" / "example-plugin.json"


def make_manifest(**overrides: Any) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "plugin_id": "sample-validator",
        "version": "1.0.0",
        "contract_version": "1.0",
        "capabilities": ["validator"],
        "supported_formats": ["FASTQ"],
        "supported_tools": ["sample-tool"],
        "input_schema": "sample.input/1.0",
        "output_schema": "sample.output/1.0",
        "execution": {
            "kind": "executable",
            "executable": "sample-tool",
            "executable_digest": None,
            "container_image": None,
            "container_digest": None,
        },
        "permissions": ["filesystem_read"],
        "network_required": False,
        "resource_limits": {
            "timeout_seconds": 30,
            "cpu_count": 1,
            "memory_mb": 256,
            "pids_limit": 32,
            "max_output_bytes": 4096,
        },
        "trust_level": "local",
        "provenance": {
            "source_repository": "https://example.invalid/sample-plugin",
            "release_id": "1.0.0",
        },
    }
    manifest.update(overrides)
    return manifest


def make_descriptor(**overrides: Any) -> PluginDescriptor:
    return PluginDescriptor.model_validate(make_manifest(**overrides))


def test_example_manifest_is_valid_and_loads(tmp_path: Path) -> None:
    registry = PluginRegistry()
    descriptor = registry.load_manifest_file(EXAMPLE_MANIFEST)
    assert descriptor.plugin_id == "example-file-validator"
    registered = registry.register_local(descriptor)
    assert registry.get("example-file-validator") == registered
    result = registry.discover_local(EXAMPLE_MANIFEST.parent)
    assert [item.plugin_id for item in result.loaded] == ["example-file-validator"]
    assert result.errors == ()


def test_builtin_registration_and_no_shadowing() -> None:
    registry = PluginRegistry()
    builtin = make_descriptor(
        plugin_id="builtin-validator",
        trust_level="builtin",
        execution={
            "kind": "builtin",
            "executable": None,
            "executable_digest": None,
            "container_image": None,
            "container_digest": None,
        },
        permissions=["filesystem_read"],
        provenance={"source_repository": "builtin:bioseclab", "release_id": "0.1.0"},
    )
    registry.register_builtin(builtin)
    assert registry.get("builtin-validator") == builtin
    assert registry.register_builtin(builtin) == builtin

    with pytest.raises(PluginRegistrationError):
        registry.register_builtin(make_descriptor(plugin_id="not-builtin"))

    shadow = make_descriptor(
        plugin_id="builtin-validator",
        version="2.0.0",
        trust_level="local",
    )
    with pytest.raises(PluginPermissionExpansionError):
        registry.register_local(shadow)


def test_local_manifest_cannot_claim_builtin_trust_or_execution() -> None:
    registry = PluginRegistry()
    with pytest.raises(PluginRegistrationError):
        registry.register_local(make_descriptor(trust_level="builtin"))
    with pytest.raises(ValidationError):
        make_descriptor(
            execution={
                "kind": "builtin",
                "executable": None,
                "executable_digest": None,
                "container_image": None,
                "container_digest": None,
            }
        )
    registry = PluginRegistry()
    with pytest.raises(PluginRegistrationError):
        registry.register_local(
            PluginDescriptor.model_validate(
                make_manifest(
                    trust_level="builtin",
                    provenance={"source_repository": "builtin:test", "release_id": "1.0.0"},
                )
            )
        )


def test_strict_manifest_rejections(tmp_path: Path) -> None:
    registry = PluginRegistry()
    bad_shell = tmp_path / "shell.json"
    bad_shell.write_text(
        json.dumps(
            make_manifest(
                execution={
                    "kind": "executable",
                    "executable": "tool && rm -rf /",
                    "executable_digest": None,
                    "container_image": None,
                    "container_digest": None,
                }
            )
        )
    )
    with pytest.raises(PluginManifestError):
        registry.load_manifest_file(bad_shell)

    mutable_tag = tmp_path / "tag.json"
    mutable_tag.write_text(
        json.dumps(
            make_manifest(
                execution={
                    "kind": "container",
                    "executable": None,
                    "executable_digest": None,
                    "container_image": "quay.io/org/tool:latest",
                    "container_digest": SHA,
                }
            )
        )
    )
    with pytest.raises(PluginManifestError):
        registry.load_manifest_file(mutable_tag)

    unknown_field = tmp_path / "extra.json"
    unknown_field.write_text(json.dumps(make_manifest(shell_command="echo hi")))
    with pytest.raises(PluginManifestError):
        registry.load_manifest_file(unknown_field)

    oversized = tmp_path / "big.json"
    oversized.write_text(" " * (MAX_MANIFEST_BYTES + 10))
    with pytest.raises(PluginManifestError):
        registry.load_manifest_file(oversized)

    bad_json = tmp_path / "invalid.json"
    bad_json.write_text("{not json")
    with pytest.raises(PluginManifestError):
        registry.load_manifest_file(bad_json)

    from support import make_symlink_or_skip

    link = tmp_path / "link.json"
    make_symlink_or_skip(EXAMPLE_MANIFEST, link)
    with pytest.raises(PluginManifestError):
        registry.load_manifest_file(link)


def test_unsupported_contract_version_rejected() -> None:
    registry = PluginRegistry()
    with pytest.raises(UnsupportedPluginContractError):
        registry.register_local(make_descriptor(contract_version="9.9"))


def test_version_update_rules_and_permission_expansion() -> None:
    registry = PluginRegistry()
    first = registry.register_local(make_descriptor())
    assert registry.register_local(first) == first

    same_version = make_descriptor(supported_formats=["FASTA"])
    with pytest.raises(PluginConflictError):
        registry.register_local(same_version)

    older = make_descriptor(version="0.9.0")
    with pytest.raises(PluginConflictError):
        registry.register_local(older)

    smaller = make_descriptor(version="1.0.1", permissions=[])
    assert registry.register_local(smaller).permissions == []

    expanding = make_descriptor(
        version="1.1.0",
        permissions=["filesystem_read", "workspace_write"],
    )
    with pytest.raises(PluginPermissionExpansionError):
        registry.register_local(expanding)

    net = make_descriptor(
        version="1.1.0",
        permissions=["filesystem_read", "process_execution"],
        network_required=True,
    )
    with pytest.raises(PluginPermissionExpansionError):
        registry.register_local(net)

    cap = make_descriptor(version="1.1.0", capabilities=["validator", "parser"])
    with pytest.raises(PluginPermissionExpansionError):
        registry.register_local(cap)


def test_discover_local_reports_valid_and_invalid_files(tmp_path: Path) -> None:
    valid = tmp_path / "valid.json"
    valid.write_text(json.dumps(make_manifest(plugin_id="valid-plugin")))
    invalid = tmp_path / "invalid.json"
    invalid.write_text(json.dumps(make_manifest(plugin_id="invalid-plugin", version="bad")))
    registry = PluginRegistry()
    result = registry.discover_local(tmp_path)
    assert [item.plugin_id for item in result.loaded] == ["valid-plugin"]
    assert len(result.errors) == 1
    assert result.errors[0].path == "invalid.json"
    assert result.errors[0].code == "PLUGIN_MANIFEST_INVALID"
    assert registry.get("valid-plugin") is not None

    with pytest.raises(PluginManifestError):
        registry.discover_local(tmp_path / "missing-dir")


def test_container_plugin_requires_digest_and_trust() -> None:
    registry = PluginRegistry()
    container = make_descriptor(
        plugin_id="container-validator",
        execution={
            "kind": "container",
            "executable": None,
            "executable_digest": None,
            "container_image": "quay.io/org/validator",
            "container_digest": SHA,
        },
        permissions=["process_execution"],
    )
    registered = registry.register_local(container)
    assert registered.execution.kind.value == "container"
    assert registered.trust_level == PluginTrustLevel.LOCAL
