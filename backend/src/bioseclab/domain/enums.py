"""Versioned shared enums for BioSecLab contracts."""

from enum import StrEnum


class ResultState(StrEnum):
    PASS = "PASS"
    WARNING = "WARNING"
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_RUN = "NOT_RUN"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FindingCategory(StrEnum):
    """Finding domains that must stay distinct in reports."""

    INTEGRITY = "INTEGRITY"
    FORMAT_VALIDITY = "FORMAT_VALIDITY"
    SCIENTIFIC_PLAUSIBILITY = "SCIENTIFIC_PLAUSIBILITY"
    SECURITY = "SECURITY"
    IDENTIFICATION = "IDENTIFICATION"
    EXECUTION = "EXECUTION"


class JobState(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class AuditAction(StrEnum):
    ARTIFACT_INTAKE = "artifact.intake"
    ANALYSIS = "analysis"
    WORKFLOW_IMPORT = "workflow.import"
    POLICY_EVALUATION = "policy.evaluation"
    APPROVAL = "approval"
    EXPORT = "export"
    MANIFEST_SIGNATURE = "manifest.signature"
    CHAOS_EXPERIMENT = "chaos.experiment"
    CHAOS_KILL_SWITCH = "chaos.kill_switch"
    PLUGIN_CHANGE = "plugin.change"
    CONFIGURATION_CHANGE = "configuration.change"


class StorageNamespace(StrEnum):
    QUARANTINE = "quarantine"
    WORKING = "working"
    APPROVED = "approved"
    EXPORTS = "exports"


class WorkflowPlatform(StrEnum):
    NEXTFLOW = "nextflow"
    SNAKEMAKE = "snakemake"
    OTHER = "other"


class ProvenanceNodeType(StrEnum):
    ARTIFACT = "artifact"
    WORKFLOW = "workflow"
    TASK = "task"
    TOOL = "tool"
    ENVIRONMENT = "environment"
    OUTPUT = "output"
    REFERENCE = "reference"
    OTHER = "other"


class PolicyOutcome(StrEnum):
    PASS = "PASS"
    WARNING = "WARNING"
    REJECT = "REJECT"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class GateState(StrEnum):
    QUARANTINED = "QUARANTINED"
    EVALUATED = "EVALUATED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPORTED = "EXPORTED"
    INVALIDATED = "INVALIDATED"


class GateApprovalAction(StrEnum):
    APPROVE = "APPROVE"
    REJECT = "REJECT"


class ApprovalStatus(StrEnum):
    ACTIVE = "ACTIVE"
    INVALIDATED = "INVALIDATED"


class PluginCapability(StrEnum):
    FILE_IDENTIFICATION = "file_identification"
    VALIDATOR = "validator"
    PARSER = "parser"
    WORKFLOW_ADAPTER = "workflow_adapter"
    SCANNER = "scanner"
    FAULT_SCENARIO = "fault_scenario"
    EXPORTER = "exporter"
    SIGNER = "signer"


class PluginPermission(StrEnum):
    FILESYSTEM_READ = "filesystem_read"
    WORKSPACE_WRITE = "workspace_write"
    PROCESS_EXECUTION = "process_execution"


class PluginTrustLevel(StrEnum):
    BUILTIN = "builtin"
    LOCAL = "local"


class PluginExecutionKind(StrEnum):
    BUILTIN = "builtin"
    EXECUTABLE = "executable"
    CONTAINER = "container"


class CoreFindingCode(StrEnum):
    """Foundation finding codes. Scientific module codes are added in later phases."""

    TOOL_NOT_ALLOWED = "TOOL_NOT_ALLOWED"
    TOOL_MISSING = "TOOL_MISSING"
    TOOL_TIMEOUT = "TOOL_TIMEOUT"
    TOOL_EXECUTION_FAILED = "TOOL_EXECUTION_FAILED"
    TOOL_OUTPUT_LIMIT = "TOOL_OUTPUT_LIMIT"
    CHECK_ERROR = "CHECK_ERROR"
    CHECK_NOT_RUN = "CHECK_NOT_RUN"
    EXECUTION_ISOLATION_WEAK = "EXECUTION_ISOLATION_WEAK"


TERMINAL_JOB_STATES: frozenset[JobState] = frozenset(
    {JobState.SUCCEEDED, JobState.FAILED, JobState.CANCELLED}
)
