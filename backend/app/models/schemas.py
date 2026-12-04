"""Canonical Pydantic v2 schemas for alerts, incident clusters, triage, and WS frames."""

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

UNKNOWN = "Unknown"

Priority = Literal["Critical", "High", "Medium", "Low"]
TriageStatus = Literal["New", "Under Review", "Escalated", "Closed"]
EntityType = Literal["src_ip", "agent"]
AuditAction = Literal[
    "status_change",
    "priority_override",
    "priority_override_cleared",
    "ai_triage",
]


class NormalizedAlert(BaseModel):
    """Normalized representation of a Wazuh 4.x alert record."""

    alert_id: str
    timestamp: datetime
    # Empty string denotes absent IP so entity correlation skips empty pivots cleanly.
    src_ip: str = ""
    dst_ip: str = ""
    src_user: str = ""
    agent_id: str = UNKNOWN
    agent_name: str = UNKNOWN
    rule_id: str = UNKNOWN
    rule_level: int = Field(default=0, ge=0, le=16)
    rule_description: str = UNKNOWN
    decoder_name: str = UNKNOWN
    rule_groups: list[str] = Field(default_factory=list)
    rule_firedtimes: int = Field(default=0, ge=0)
    mitre_ids: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    full_log: str = ""
    raw_event: dict[str, Any] = Field(default_factory=dict)
    ingest_warnings: list[str] = Field(default_factory=list)

    @field_validator("rule_level", mode="before")
    @classmethod
    def _clamp_rule_level(cls, value: Any) -> int:
        if isinstance(value, bool):
            return 0
        try:
            parsed = int(float(value))
        except (TypeError, ValueError):
            parsed = 0
        return max(0, min(16, parsed))


class LLMRawOutput(BaseModel):
    """Structured JSON schema expected from an AI triage model."""

    model_config = ConfigDict(extra="forbid")

    incident_title: str
    severity: Priority
    executive_summary: str
    root_cause_analysis: str
    mitre_tactics: list[str] = Field(default_factory=list)
    cited_alert_ids: list[str] = Field(default_factory=list)
    suggested_response_steps: list[str] = Field(default_factory=list)

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().title()
        return value


class LLMTriageResponse(LLMRawOutput):
    """StateFence-validated AI triage brief returned to the SOC workstation."""

    is_guardrail_altered: bool = False
    guardrail_notes: list[str] = Field(default_factory=list)
    provider: str
    model: str
    generated_at: datetime


class AuditEntry(BaseModel):
    """Immutable audit log record for human analyst triage actions and AI decisions."""

    timestamp: datetime
    cluster_id: str
    actor: str = "Tier-2 SOC Analyst"
    action: AuditAction
    from_value: str
    to_value: str
    reason: str = ""


class IncidentSummary(BaseModel):
    """Lightweight cluster metadata used in the queue table and WebSocket updates."""

    cluster_id: str
    entity_key: str
    entity_type: EntityType
    src_ip: str = ""
    agent_names: list[str] = Field(default_factory=list)
    first_seen: datetime
    last_seen: datetime
    updated_at: datetime
    alert_count: int
    max_rule_level: int
    rule_variety: int
    rba_risk_score: float
    priority_level: Priority
    priority_override: Optional[Priority] = None
    override_reason: str = ""
    effective_priority: Priority = "Low"
    status: TriageStatus = "New"
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)
    triage_result: Optional[LLMTriageResponse] = None
    triage_stale: bool = False


class IncidentCluster(IncidentSummary):
    """Full correlated incident cluster including member NormalizedAlert logs and audit trail."""

    alerts: list[NormalizedAlert] = Field(default_factory=list)
    audit_log: list[AuditEntry] = Field(default_factory=list)

    def to_summary(self) -> IncidentSummary:
        """Return an IncidentSummary projection without raw alerts or full audit history."""
        return IncidentSummary.model_validate(
            self.model_dump(exclude={"alerts", "audit_log"})
        )


class Metrics(BaseModel):
    """Live SOC queue telemetry metrics."""

    total_ingested_alerts: int
    total_clusters: int
    active_incidents: int
    qrr_percent: float
    critical_incidents: int
    by_priority: dict[str, int]


class SimulationState(BaseModel):
    """Telemetry replay controller status."""

    running: bool = False
    speed: float = 1.0
    processed: int = 0
    total: int = 0
    rejected: int = 0
    started_at: Optional[datetime] = None
    completed: bool = False


class StatusUpdate(BaseModel):
    """Request payload for updating an incident's triage status."""

    status: TriageStatus
    actor: str = Field(default="Tier-2 SOC Analyst", max_length=80)

    @field_validator("status", mode="before")
    @classmethod
    def _legacy_investigating_alias(cls, value: Any) -> Any:
        if isinstance(value, str) and value.strip() == "Investigating":
            return "Under Review"
        return value


class PriorityOverrideRequest(BaseModel):
    """Request payload for manual analyst priority override (or clearing via null)."""

    priority: Optional[Priority] = None
    reason: str = Field(default="", max_length=280)
    actor: str = Field(default="Tier-2 SOC Analyst", max_length=80)


class SimulationStartRequest(BaseModel):
    """Request payload for starting the synthetic telemetry replay."""

    speed: float = Field(default=1.0, gt=0.0, le=100.0)
    instant: bool = False


class RBAWeights(BaseModel):
    """Tunable continuous Risk-Based Alerting formula weights."""

    w_level: float = Field(default=1.5, ge=0.0, le=20.0)
    w_count: float = Field(default=3.0, ge=0.0, le=20.0)
    w_variety: float = Field(default=2.5, ge=0.0, le=20.0)
    w_tactic: float = Field(default=5.0, ge=0.0, le=20.0)


class WSFrame(BaseModel):
    """WebSocket broadcast envelope."""

    type: str
    payload: Any
