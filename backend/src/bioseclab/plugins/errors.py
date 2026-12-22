"""Plugin registry errors."""

from __future__ import annotations

from bioseclab.errors import BioSecLabError


class PluginError(BioSecLabError):
    code = "PLUGIN_ERROR"


class PluginManifestError(PluginError):
    code = "PLUGIN_MANIFEST_INVALID"


class PluginRegistrationError(PluginError):
    code = "PLUGIN_REGISTRATION_FAILED"


class PluginConflictError(PluginError):
    code = "PLUGIN_CONFLICT"


class PluginPermissionExpansionError(PluginError):
    code = "PLUGIN_PERMISSION_EXPANSION"


class UnsupportedPluginContractError(PluginError):
    code = "PLUGIN_CONTRACT_UNSUPPORTED"
