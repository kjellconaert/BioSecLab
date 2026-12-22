"""Pipeline Chaos Lab errors."""

from __future__ import annotations

from bioseclab.errors import BioSecLabError, ConflictError


class ChaosError(BioSecLabError):
    code = "CHAOS_ERROR"


class ChaosKillSwitchActiveError(ChaosError, ConflictError):
    code = "CHAOS_KILL_SWITCH_ACTIVE"


class ChaosScenarioNotFoundError(ChaosError):
    code = "CHAOS_SCENARIO_NOT_FOUND"


class ChaosTargetError(ChaosError):
    code = "CHAOS_TARGET_INVALID"


class ChaosExecutionError(ChaosError):
    code = "CHAOS_EXECUTION_ERROR"
