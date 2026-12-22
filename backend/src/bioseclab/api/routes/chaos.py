"""Pipeline Chaos Lab API routes."""

from __future__ import annotations

from typing import cast

from fastapi import APIRouter, Query, Request

from bioseclab.api.schemas import (
    ChaosExperimentRequest,
    ChaosKillSwitchRequest,
    ChaosKillSwitchResetRequest,
)
from bioseclab.core.jobs import JobManager
from bioseclab.domain import Experiment, Job
from bioseclab.modules.chaos_lab import (
    ChaosLabService,
    ExperimentReport,
    ExperimentRequest,
    KillSwitchState,
    ScenarioDefinition,
)

router = APIRouter(prefix="/chaos", tags=["chaos-lab"])


@router.get("/scenarios", response_model=list[ScenarioDefinition])
def list_chaos_scenarios(request: Request) -> list[ScenarioDefinition]:
    service = cast(ChaosLabService, request.app.state.chaos_service)
    return service.list_scenarios()


@router.post("/experiments", response_model=Job)
def submit_chaos_experiment(payload: ChaosExperimentRequest, request: Request) -> Job:
    service = cast(ChaosLabService, request.app.state.chaos_service)
    job_manager = cast(JobManager, request.app.state.job_manager)
    return service.submit_experiment(
        job_manager,
        ExperimentRequest(
            scenario_id=payload.scenario_id,
            seed=payload.seed,
            target_id=payload.target_id,
            mode=payload.mode,
            actor=payload.actor,
        ),
    )


@router.get("/experiments", response_model=list[Experiment])
def list_chaos_experiments(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[Experiment]:
    service = cast(ChaosLabService, request.app.state.chaos_service)
    return service.list_experiments(limit=limit, offset=offset)


@router.get("/experiments/{experiment_id}", response_model=Experiment)
def get_chaos_experiment(experiment_id: str, request: Request) -> Experiment:
    service = cast(ChaosLabService, request.app.state.chaos_service)
    return service.get_experiment(experiment_id)


@router.get("/experiments/{experiment_id}/report", response_model=ExperimentReport)
def get_chaos_experiment_report(experiment_id: str, request: Request) -> ExperimentReport:
    service = cast(ChaosLabService, request.app.state.chaos_service)
    return service.get_report(experiment_id)


@router.get("/kill-switch", response_model=KillSwitchState)
def get_chaos_kill_switch(request: Request) -> KillSwitchState:
    service = cast(ChaosLabService, request.app.state.chaos_service)
    return service.kill_switch_state()


@router.post("/kill-switch", response_model=KillSwitchState)
def activate_chaos_kill_switch(
    payload: ChaosKillSwitchRequest, request: Request
) -> KillSwitchState:
    service = cast(ChaosLabService, request.app.state.chaos_service)
    return service.activate_kill_switch(payload.reason, actor=payload.actor)


@router.post("/kill-switch/reset", response_model=KillSwitchState)
def reset_chaos_kill_switch(
    payload: ChaosKillSwitchResetRequest, request: Request
) -> KillSwitchState:
    service = cast(ChaosLabService, request.app.state.chaos_service)
    return service.reset_kill_switch(actor=payload.actor)
