"""Built-in scenario plugin descriptors for Pipeline Chaos Lab."""

from __future__ import annotations

from bioseclab.domain import (
    PluginCapability,
    PluginDescriptor,
    PluginExecution,
    PluginExecutionKind,
    PluginPermission,
    PluginProvenance,
    PluginTrustLevel,
)
from bioseclab.modules.chaos_lab.models import (
    CHAOS_SCENARIO_CONTRACT_VERSION,
    ScenarioDefinition,
)
from bioseclab.modules.chaos_lab.scenarios import ScenarioRegistry
from bioseclab.plugins import PluginRegistry


def build_chaos_plugin_descriptor(definition: ScenarioDefinition) -> PluginDescriptor:
    return PluginDescriptor(
        plugin_id=definition.plugin_id,
        version=definition.scenario_version,
        contract_version=CHAOS_SCENARIO_CONTRACT_VERSION,
        capabilities=[PluginCapability.FAULT_SCENARIO],
        supported_formats=["synthetic-labrange"],
        supported_tools=["builtin", "python3", "synthetic_aligner"],
        input_schema="bioseclab.chaos.scenario.input/1.0",
        output_schema="bioseclab.chaos.experiment.report/1.0",
        execution=PluginExecution(kind=PluginExecutionKind.BUILTIN),
        permissions=[
            PluginPermission.FILESYSTEM_READ,
            PluginPermission.WORKSPACE_WRITE,
            PluginPermission.PROCESS_EXECUTION,
        ],
        network_required=False,
        resource_limits=definition.resource_budget,
        trust_level=PluginTrustLevel.BUILTIN,
        provenance=PluginProvenance(
            source_repository="builtin:bioseclab",
            release_id=definition.scenario_version,
        ),
    )


def register_chaos_plugins(
    registry: PluginRegistry, scenarios: ScenarioRegistry
) -> list[PluginDescriptor]:
    registered: list[PluginDescriptor] = []
    for definition in scenarios.list():
        registered.append(registry.register_builtin(build_chaos_plugin_descriptor(definition)))
    return registered
