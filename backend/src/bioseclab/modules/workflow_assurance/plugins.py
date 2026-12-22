"""Built-in Workflow Assurance plugin descriptor."""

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
from bioseclab.modules.workflow_assurance.models import (
    WORKFLOW_PLUGIN_ID,
    WORKFLOW_PLUGIN_VERSION,
)
from bioseclab.plugins import PluginRegistry


def build_workflow_plugin_descriptor(settings: Settings) -> PluginDescriptor:
    return PluginDescriptor(
        plugin_id=WORKFLOW_PLUGIN_ID,
        version=WORKFLOW_PLUGIN_VERSION,
        contract_version="1.0",
        capabilities=[PluginCapability.WORKFLOW_ADAPTER, PluginCapability.PARSER],
        supported_formats=["nextflow", "snakemake"],
        supported_tools=["builtin"],
        input_schema="bioseclab.workflow_assurance.input/1.0",
        output_schema="bioseclab.workflow_assurance.report/1.0",
        execution=PluginExecution(kind=PluginExecutionKind.BUILTIN),
        permissions=[PluginPermission.FILESYSTEM_READ],
        network_required=False,
        resource_limits=ResourceBudget(
            timeout_seconds=settings.sentinel_tool_timeout_seconds,
            cpu_count=1,
            memory_mb=512,
            pids_limit=64,
            max_output_bytes=settings.sentinel_tool_max_output_bytes,
        ),
        trust_level=PluginTrustLevel.BUILTIN,
        provenance=PluginProvenance(
            source_repository="builtin:bioseclab",
            release_id=WORKFLOW_PLUGIN_VERSION,
        ),
    )


def register_workflow_plugin(registry: PluginRegistry, settings: Settings) -> PluginDescriptor:
    return registry.register_builtin(build_workflow_plugin_descriptor(settings))
