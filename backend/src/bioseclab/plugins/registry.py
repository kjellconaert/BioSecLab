"""Versioned plugin registry with strict manifest validation and local discovery."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from bioseclab.domain import (
    PluginDescriptor,
    PluginTrustLevel,
)
from bioseclab.plugins.errors import (
    PluginConflictError,
    PluginManifestError,
    PluginPermissionExpansionError,
    PluginRegistrationError,
    UnsupportedPluginContractError,
)

PLUGIN_CONTRACT_VERSION = "1.0"
SUPPORTED_CONTRACT_VERSIONS = frozenset({PLUGIN_CONTRACT_VERSION})
MAX_MANIFEST_BYTES = 256 * 1024


@dataclass(frozen=True)
class PluginDiscoveryIssue:
    path: str
    code: str
    message: str


@dataclass(frozen=True)
class PluginDiscoveryResult:
    loaded: tuple[PluginDescriptor, ...]
    errors: tuple[PluginDiscoveryIssue, ...]


def _semver_tuple(version: str) -> tuple[int, int, int]:
    core = version.split("-", 1)[0].split("+", 1)[0]
    parts = core.split(".")
    return int(parts[0]), int(parts[1]), int(parts[2])


class PluginRegistry:
    """Holds built-in and locally discovered plugin descriptors.

    Registration only validates and stores manifests. It never executes plugin code.
    """

    def __init__(
        self,
        *,
        supported_contract_versions: frozenset[str] = SUPPORTED_CONTRACT_VERSIONS,
    ) -> None:
        self._supported_contract_versions = supported_contract_versions
        self._plugins: dict[str, PluginDescriptor] = {}
        self._builtin_ids: set[str] = set()

    def __len__(self) -> int:
        return len(self._plugins)

    def get(self, plugin_id: str) -> PluginDescriptor | None:
        return self._plugins.get(plugin_id)

    def list_descriptors(self) -> tuple[PluginDescriptor, ...]:
        return tuple(self._plugins[key] for key in sorted(self._plugins))

    def register_builtin(self, descriptor: PluginDescriptor) -> PluginDescriptor:
        if descriptor.trust_level != PluginTrustLevel.BUILTIN:
            raise PluginRegistrationError("Built-in registration requires builtin trust_level.")
        self._validate_contract(descriptor)
        existing = self._plugins.get(descriptor.plugin_id)
        if existing is not None:
            if existing == descriptor:
                return existing
            raise PluginConflictError(
                f"Plugin '{descriptor.plugin_id}' is already registered with different content."
            )
        self._plugins[descriptor.plugin_id] = descriptor
        self._builtin_ids.add(descriptor.plugin_id)
        return descriptor

    def register_local(self, descriptor: PluginDescriptor) -> PluginDescriptor:
        if descriptor.trust_level != PluginTrustLevel.LOCAL:
            raise PluginRegistrationError(
                "Local plugin manifests cannot claim builtin trust_level."
            )
        self._validate_contract(descriptor)
        existing = self._plugins.get(descriptor.plugin_id)
        if existing is not None and existing.trust_level == PluginTrustLevel.BUILTIN:
            raise PluginPermissionExpansionError(
                "Local plugin manifests cannot replace or shadow a built-in plugin."
            )
        if existing is None:
            self._plugins[descriptor.plugin_id] = descriptor
            return descriptor
        if existing == descriptor:
            return existing
        if existing.version == descriptor.version:
            raise PluginConflictError(
                f"Plugin '{descriptor.plugin_id}' version '{descriptor.version}' already exists "
                "with different content."
            )
        if _semver_tuple(descriptor.version) <= _semver_tuple(existing.version):
            raise PluginConflictError(
                "Plugin updates must use a greater semantic version than the registered version."
            )
        self._check_no_expansion(existing, descriptor)
        self._plugins[descriptor.plugin_id] = descriptor
        return descriptor

    def load_manifest_file(self, path: Path) -> PluginDescriptor:
        manifest_path = Path(path)
        try:
            if manifest_path.is_symlink() or not manifest_path.is_file():
                raise PluginManifestError("Plugin manifest must be a regular, non-symlink file.")
            with manifest_path.open("rb") as handle:
                raw = handle.read(MAX_MANIFEST_BYTES + 1)
        except PluginManifestError:
            raise
        except OSError as exc:
            raise PluginManifestError("Could not read plugin manifest file.") from exc
        if len(raw) > MAX_MANIFEST_BYTES:
            raise PluginManifestError("Plugin manifest exceeds the maximum size.")
        try:
            payload: Any = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PluginManifestError("Plugin manifest is not valid UTF-8 JSON.") from exc
        if not isinstance(payload, dict):
            raise PluginManifestError("Plugin manifest JSON must be an object.")
        try:
            return PluginDescriptor.model_validate(payload)
        except ValidationError as exc:
            summary = "; ".join(
                f"{'.'.join(str(part) for part in err['loc']) or 'manifest'}: {err['msg']}"
                for err in exc.errors()[:5]
            )
            raise PluginManifestError(f"Plugin manifest validation failed: {summary}") from exc

    def discover_local(self, directory: Path) -> PluginDiscoveryResult:
        manifest_dir = Path(directory)
        if not manifest_dir.is_dir():
            raise PluginManifestError(
                "Plugin manifest directory does not exist or is not a directory."
            )
        loaded: list[PluginDescriptor] = []
        errors: list[PluginDiscoveryIssue] = []
        for manifest_path in sorted(manifest_dir.glob("*.json")):
            try:
                descriptor = self.load_manifest_file(manifest_path)
                registered = self.register_local(descriptor)
                loaded.append(registered)
            except PluginManifestError as exc:
                errors.append(
                    PluginDiscoveryIssue(
                        path=manifest_path.name, code=exc.code, message=exc.message
                    )
                )
            except (
                PluginRegistrationError,
                PluginConflictError,
                PluginPermissionExpansionError,
                UnsupportedPluginContractError,
            ) as exc:
                errors.append(
                    PluginDiscoveryIssue(
                        path=manifest_path.name, code=exc.code, message=exc.message
                    )
                )
        return PluginDiscoveryResult(loaded=tuple(loaded), errors=tuple(errors))

    def _validate_contract(self, descriptor: PluginDescriptor) -> None:
        if descriptor.contract_version not in self._supported_contract_versions:
            raise UnsupportedPluginContractError(
                f"Plugin contract version '{descriptor.contract_version}' is not supported."
            )

    @staticmethod
    def _check_no_expansion(existing: PluginDescriptor, candidate: PluginDescriptor) -> None:
        old_permissions = set(existing.permissions)
        new_permissions = set(candidate.permissions)
        if not new_permissions.issubset(old_permissions):
            added = ", ".join(sorted(p.value for p in new_permissions - old_permissions))
            raise PluginPermissionExpansionError(f"Plugin update expands permissions: {added}.")
        old_capabilities = set(existing.capabilities)
        new_capabilities = set(candidate.capabilities)
        if not new_capabilities.issubset(old_capabilities):
            added_caps = ", ".join(sorted(p.value for p in new_capabilities - old_capabilities))
            raise PluginPermissionExpansionError(
                f"Plugin update expands capabilities: {added_caps}."
            )
        if candidate.network_required and not existing.network_required:
            raise PluginPermissionExpansionError(
                "Plugin update cannot enable network access silently."
            )
