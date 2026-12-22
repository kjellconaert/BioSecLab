"""Built-in Sentinel plugin descriptor and registration."""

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
from bioseclab.modules.sentinel.models import (
    SENTINEL_PLUGIN_ID,
    SENTINEL_PLUGIN_VERSION,
)
from bioseclab.plugins import PluginRegistry


def build_sentinel_plugin_descriptor(settings: Settings) -> PluginDescriptor:
    return PluginDescriptor(
        plugin_id=SENTINEL_PLUGIN_ID,
        version=SENTINEL_PLUGIN_VERSION,
        contract_version="1.0",
        capabilities=[
            PluginCapability.FILE_IDENTIFICATION,
            PluginCapability.VALIDATOR,
            PluginCapability.PARSER,
        ],
        supported_formats=["FASTQ", "FASTA", "VCF", "BAM"],
        supported_tools=["builtin", "file", "seqkit", "bcftools", "samtools", "gzip"],
        input_schema="bioseclab.sentinel.input/1.0",
        output_schema="bioseclab.sentinel.report/1.0",
        execution=PluginExecution(kind=PluginExecutionKind.BUILTIN),
        permissions=[
            PluginPermission.FILESYSTEM_READ,
            PluginPermission.PROCESS_EXECUTION,
        ],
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
            release_id=SENTINEL_PLUGIN_VERSION,
        ),
    )


def register_sentinel_plugin(registry: PluginRegistry, settings: Settings) -> PluginDescriptor:
    return registry.register_builtin(build_sentinel_plugin_descriptor(settings))
