"""Plugin manifest contracts and registry."""

from bioseclab.plugins.errors import (
    PluginConflictError,
    PluginError,
    PluginManifestError,
    PluginPermissionExpansionError,
    PluginRegistrationError,
    UnsupportedPluginContractError,
)
from bioseclab.plugins.registry import (
    MAX_MANIFEST_BYTES,
    PLUGIN_CONTRACT_VERSION,
    SUPPORTED_CONTRACT_VERSIONS,
    PluginDiscoveryIssue,
    PluginDiscoveryResult,
    PluginRegistry,
)

__all__ = [
    "MAX_MANIFEST_BYTES",
    "PLUGIN_CONTRACT_VERSION",
    "SUPPORTED_CONTRACT_VERSIONS",
    "PluginConflictError",
    "PluginDiscoveryIssue",
    "PluginDiscoveryResult",
    "PluginError",
    "PluginManifestError",
    "PluginPermissionExpansionError",
    "PluginRegistrationError",
    "PluginRegistry",
    "UnsupportedPluginContractError",
]
