"""REST API routes for incident triage, metrics, StateFence inspection, and simulation."""

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from app.config import Settings
from app.models.schemas import (
    AuditEntry,
    IncidentCluster,
    IncidentSummary,
    Metrics,
    PriorityOverrideRequest,
    SimulationStartRequest,
    SimulationState,
    StatusUpdate,
)
from app.services.correlate import CorrelationEngine
from app.services.llm_triage import triage_cluster
from app.services.runtime_config import (
    ConfigUpdate,
    RuntimeConfig,
    apply_update,
    build_runtime_config,
)
from app.services.simulation import SimulationController
from app.services.sources import (
    SourceConfig,
    SourceError,
    SourceManager,
    SourceStatus,
    SourceSwitchRequest,
)
from app.services.statefence import build_triage_prompt_report

router = APIRouter(prefix="/api")


def _get_cluster_or_404(
    engine: CorrelationEngine, cluster_id: str
) -> IncidentCluster:
    cluster = engine.get(cluster_id)
    if cluster is None:
        raise HTTPException(
            status_code=404, detail=f"Incident cluster '{cluster_id}' not found"
        )
    return cluster


@router.get("/health")
async def health() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok"}


@router.get("/status")
async def get_status(request: Request) -> dict[str, Any]:
    """Return active AI provider, model, telemetry source, simulation state, and WS client count."""
    settings: Settings = request.app.state.settings
    sim: SimulationController = request.app.state.simulation
    manager = request.app.state.ws_manager
    sources: SourceManager = request.app.state.sources
    engine: CorrelationEngine = request.app.state.engine
    return {
        "provider": settings.AI_PROVIDER,
        "model": settings.active_model(),
        "simulation": sim.state,
        "ws_clients": manager.client_count,
        "window_minutes": engine.window_minutes,
        "source": sources.status,
    }


@router.get("/config", response_model=RuntimeConfig)
async def get_runtime_config(request: Request) -> RuntimeConfig:
    """Return current correlation, RBA, and sanitized LLM configuration."""
    settings: Settings = request.app.state.settings
    engine: CorrelationEngine = request.app.state.engine
    return build_runtime_config(settings, engine)


@router.put("/config", response_model=RuntimeConfig)
async def update_runtime_config(
    body: ConfigUpdate, request: Request
) -> RuntimeConfig:
    """Apply runtime correlation/RBA/LLM settings, rescore clusters, and broadcast SNAPSHOT."""
    settings: Settings = request.app.state.settings
    engine: CorrelationEngine = request.app.state.engine
    sim: SimulationController = request.app.state.simulation
    manager = request.app.state.ws_manager

    updated = apply_update(settings, engine, body)
    await manager.broadcast(
        {
            "type": "SNAPSHOT",
            "payload": {
                "incidents": engine.list_clusters(),
                "metrics": engine.metrics(),
                "simulation": sim.state,
            },
        }
    )
    return updated


@router.get("/source", response_model=SourceStatus)
async def get_source(request: Request) -> SourceStatus:
    """Return current telemetry ingestion source status."""
    sources: SourceManager = request.app.state.sources
    return sources.status


@router.put("/source", response_model=SourceStatus)
async def switch_source(
    body: SourceSwitchRequest, request: Request
) -> SourceStatus:
    """Validate and switch telemetry source, optionally starting immediate/streamed ingestion."""
    sources: SourceManager = request.app.state.sources
    sim: SimulationController = request.app.state.simulation
    engine: CorrelationEngine = request.app.state.engine
    manager = request.app.state.ws_manager

    prev_cfg = sources.config
    try:
        sources.set_source(SourceConfig(kind=body.kind, endpoint=body.endpoint))
    except SourceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await sim.reset()

    if body.autostart:
        try:
            await sim.start(speed=body.speed, instant=body.instant)
        except SourceError as exc:
            sources.set_source(prev_cfg)
            await manager.broadcast({"type": "SOURCE_UPDATED", "payload": sources.status})
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    await manager.broadcast({"type": "SOURCE_UPDATED", "payload": sources.status})
    return sources.status


@router.get("/metrics", response_model=Metrics)
async def get_metrics(request: Request) -> Metrics:
    """Return live SOC queue telemetry metrics."""
    engine: CorrelationEngine = request.app.state.engine
    return engine.metrics()


@router.get("/incidents", response_model=list[IncidentSummary])
async def list_incidents(request: Request) -> list[IncidentSummary]:
    """Return all correlated incident clusters sorted descending by RBA risk score."""
    engine: CorrelationEngine = request.app.state.engine
    return engine.list_clusters()


@router.get("/incidents/{cluster_id}", response_model=IncidentCluster)
async def get_incident(cluster_id: str, request: Request) -> IncidentCluster:
    """Return full details and raw Wazuh alerts for a single incident cluster."""
    engine: CorrelationEngine = request.app.state.engine
    return _get_cluster_or_404(engine, cluster_id)


@router.get("/incidents/{cluster_id}/prompt")
async def get_incident_prompt(
    cluster_id: str, request: Request
) -> dict[str, Any]:
    """Inspect the exact StateFence spotlighted prompt constructed for this cluster."""
    engine: CorrelationEngine = request.app.state.engine
    settings: Settings = request.app.state.settings
    cluster = _get_cluster_or_404(engine, cluster_id)
    report = build_triage_prompt_report(
        cluster,
        token_budget=settings.PROMPT_TOKEN_BUDGET,
        sample_chars=settings.PROMPT_LOG_SAMPLE_CHARS,
    )
    return {
        "cluster_id": cluster_id,
        "system": report.system,
        "user": report.user,
        "injection_count": report.injection_count,
        "stitching_count": report.stitching_count,
        "estimated_tokens": report.estimated_tokens,
        "token_budget": report.token_budget,
        "groups_total": report.groups_total,
        "groups_included": report.groups_included,
    }


@router.post("/incidents/{cluster_id}/summarize", response_model=IncidentCluster)
async def summarize_incident(
    cluster_id: str, request: Request
) -> IncidentCluster:
    """Trigger StateFence-guarded AI triage for an incident cluster."""
    engine: CorrelationEngine = request.app.state.engine
    settings: Settings = request.app.state.settings
    manager = request.app.state.ws_manager

    cluster = _get_cluster_or_404(engine, cluster_id)
    triage_resp = await triage_cluster(cluster, settings)
    updated = engine.set_triage(cluster_id, triage_resp)
    if updated is None:
        raise HTTPException(status_code=404, detail="Incident cluster disappeared")

    await manager.broadcast(
        {"type": "INCIDENT_UPDATED", "payload": updated.to_summary()}
    )
    return updated


@router.patch("/incidents/{cluster_id}/status", response_model=IncidentSummary)
async def update_incident_status(
    cluster_id: str, body: StatusUpdate, request: Request
) -> IncidentSummary:
    """Update analyst triage status (New, Under Review, Escalated, Closed)."""
    engine: CorrelationEngine = request.app.state.engine
    manager = request.app.state.ws_manager

    summary = engine.set_status(cluster_id, body.status, actor=body.actor)
    if summary is None:
        raise HTTPException(
            status_code=404, detail=f"Incident cluster '{cluster_id}' not found"
        )

    await manager.broadcast({"type": "INCIDENT_UPDATED", "payload": summary})
    await manager.broadcast(
        {"type": "METRICS_UPDATED", "payload": engine.metrics()}
    )
    return summary


@router.patch("/incidents/{cluster_id}/priority", response_model=IncidentSummary)
async def override_incident_priority(
    cluster_id: str, body: PriorityOverrideRequest, request: Request
) -> IncidentSummary:
    """Apply or clear a manual analyst priority override while keeping RBA score intact."""
    engine: CorrelationEngine = request.app.state.engine
    manager = request.app.state.ws_manager

    summary = engine.set_priority_override(
        cluster_id,
        priority=body.priority,
        reason=body.reason,
        actor=body.actor,
    )
    if summary is None:
        raise HTTPException(
            status_code=404, detail=f"Incident cluster '{cluster_id}' not found"
        )

    await manager.broadcast({"type": "INCIDENT_UPDATED", "payload": summary})
    await manager.broadcast(
        {"type": "METRICS_UPDATED", "payload": engine.metrics()}
    )
    return summary


@router.get("/audit", response_model=list[AuditEntry])
async def get_audit_log(
    request: Request, limit: int = Query(default=100, ge=1, le=500)
) -> list[AuditEntry]:
    """Return recent analyst workflow decisions and AI triage audit entries."""
    engine: CorrelationEngine = request.app.state.engine
    return engine.audit(limit=limit)


@router.post("/simulation/start", response_model=SimulationState)
async def start_simulation(
    body: SimulationStartRequest, request: Request
) -> SimulationState:
    """Start (or restart) Wazuh telemetry ingestion from the configured source."""
    sim: SimulationController = request.app.state.simulation
    try:
        return await sim.start(speed=body.speed, instant=body.instant)
    except SourceError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.post("/simulation/stop", response_model=SimulationState)
async def stop_simulation(request: Request) -> SimulationState:
    """Stop an active telemetry replay."""
    sim: SimulationController = request.app.state.simulation
    return await sim.stop()


@router.post("/simulation/reset", response_model=SimulationState)
async def reset_simulation(request: Request) -> SimulationState:
    """Stop replay and clear the incident queue back to the initial empty state."""
    sim: SimulationController = request.app.state.simulation
    return await sim.reset()


@router.get("/simulation", response_model=SimulationState)
async def get_simulation(request: Request) -> SimulationState:
    """Return current telemetry replay status."""
    sim: SimulationController = request.app.state.simulation
    return sim.state
