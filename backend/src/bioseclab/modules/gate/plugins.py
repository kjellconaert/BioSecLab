"""Built-in Airgap Scientific Gate plugin descriptor."""

from __future__ import annotations

from bioseclab.config import Settings
from bioseclab.domain import (
    PluginCapability,
    PluginDescriptor,
    PluginExecution,
    PluginExecutionKind,
    PluginPermission,
    PluginProvenance,
    PluginTrustLevel,
    ResourceBudget,
)
from bioseclab.modules.gate.models import GATE_PLUGIN_ID, GATE_PLUGIN_VERSION
from bioseclab.plugins import PluginRegistry


def build_gate_plugin_descriptor(settings: Settings) -> PluginDescriptor:
    return PluginDescriptor(
        plugin_id=GATE_PLUGIN_ID,
        version=GATE_PLUGIN_VERSION,
        contract_version="1.0",
        capabilities=[
            PluginCapability.EXPORTER,
            PluginCapability.SIGNER,
            PluginCapability.WORKFLOW_ADAPTER,
        ],
        supported_formats=["gate-manifest", "in-toto-statement"],
        supported_tools=["builtin", "openssl"],
        input_schema="bioseclab.gate.input/1.0",
        output_schema="bioseclab.gate.report/1.0",
        execution=PluginExecution(kind=PluginExecutionKind.BUILTIN),
        permissions=[
            PluginPermission.FILESYSTEM_READ,
            PluginPermission.WORKSPACE_WRITE,
            PluginPermission.PROCESS_EXECUTION,
        ],
        network_required=False,
        resource_limits=ResourceBudget(
            timeout_seconds=settings.gate_crypto_timeout_seconds,
            cpu_count=1,
            memory_mb=512,
            pids_limit=64,
            max_output_bytes=settings.sentinel_tool_max_output_bytes,
        ),
        trust_level=PluginTrustLevel.BUILTIN,
        provenance=PluginProvenance(
            source_repository="builtin:bioseclab",
            release_id=GATE_PLUGIN_VERSION,
        ),
    )


def register_gate_plugin(registry: PluginRegistry, settings: Settings) -> PluginDescriptor:
    return registry.register_builtin(build_gate_plugin_descriptor(settings))
