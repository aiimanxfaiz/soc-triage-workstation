"""Sliding-window entity correlation engine and continuous Risk-Based Alerting (RBA)."""

from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
import math

from app.models.schemas import (
    AuditAction,
    AuditEntry,
    EntityType,
    IncidentCluster,
    IncidentSummary,
    LLMTriageResponse,
    Metrics,
    NormalizedAlert,
    Priority,
    RBAWeights,
    TriageStatus,
)

PRIORITY_RANK: dict[Priority, int] = {
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}

HIGH_IMPACT_TACTICS = frozenset(
    {"Credential Access", "Execution", "Privilege Escalation"}
)


def compute_rba(
    max_level: int,
    count: int,
    variety: int,
    tactics: Iterable[str],
    weights: RBAWeights | None = None,
) -> float:
    """Compute continuous Risk-Based Alerting score for an incident cluster.

    Formula:
        RBA = (w_level * max_level) + (w_count * ln(1 + count)) + (w_variety * variety) + tactic_boost
    where tactic_boost adds w_tactic if Credential Access, Execution, or Privilege Escalation
    is present.
    """
    w = weights or RBAWeights()
    tactic_set = set(tactics)
    tactic_boost = w.w_tactic if (tactic_set & HIGH_IMPACT_TACTICS) else 0.0
    score = (
        (w.w_level * max_level)
        + (w.w_count * math.log(1 + count))
        + (w.w_variety * variety)
        + tactic_boost
    )
    return round(score, 2)


def priority_from_score(score: float) -> Priority:
    """Map continuous RBA score to SOC queue priority tier."""
    if score >= 25.0:
        return "Critical"
    if score >= 16.0:
        return "High"
    if score >= 9.0:
        return "Medium"
    return "Low"


def resolve_entity(alert: NormalizedAlert) -> tuple[str, EntityType]:
    """Determine correlation entity key.

    Groups by `src_ip` when present so multi-stage attacks from an external or lateral IP
    converge across targeted hosts, falling back to `agent:<agent_id>` for host-local
    telemetry. This prevents benign health checks or cron jobs on a web server from merging
    into an active attacker cluster targeting that same agent.
    """
    if alert.src_ip and alert.src_ip != "-":
        return alert.src_ip, "src_ip"
    return f"agent:{alert.agent_id}", "agent"


class CorrelationEngine:
    """In-memory sliding-window (delta-t) alert correlator and RBA queue."""

    SUPPORTS_DST_IP_PIVOT = True

    def __init__(
        self,
        window_minutes: int = 10,
        weights: RBAWeights | None = None,
        pivot_dst_ip: bool = False,
    ) -> None:
        self._window_minutes = window_minutes
        self._window = timedelta(minutes=window_minutes)
        self._weights = weights or RBAWeights()
        self._pivot_dst_ip = pivot_dst_ip
        self._clusters: dict[str, IncidentCluster] = {}
        self._active_by_entity: dict[str, str] = {}
        self._audit: list[AuditEntry] = []
        self._counter = 0
        self._ingested = 0

    @property
    def window_minutes(self) -> int:
        """Current sliding correlation window duration in minutes."""
        return self._window_minutes

    @property
    def weights(self) -> RBAWeights:
        """Current RBA formula weights."""
        return self._weights

    @property
    def pivot_dst_ip(self) -> bool:
        """Whether destination IP pivoting is active during ingestion."""
        return self._pivot_dst_ip

    def configure(
        self,
        window_minutes: int | None = None,
        weights: RBAWeights | None = None,
        pivot_dst_ip: bool | None = None,
    ) -> None:
        """Update correlation parameters at runtime and rescore existing clusters."""
        if window_minutes is not None:
            self._window_minutes = window_minutes
            self._window = timedelta(minutes=window_minutes)
        if weights is not None:
            self._weights = weights
        if pivot_dst_ip is not None:
            self._pivot_dst_ip = pivot_dst_ip
        self.rescore_all()

    def rescore_all(self) -> None:
        """Recompute RBA scores and derived tiers for every active cluster."""
        for cluster in self._clusters.values():
            self._rescore(cluster)

    def reset(self) -> None:
        """Clear all correlated clusters, audit logs, and telemetry counters."""
        self._clusters.clear()
        self._active_by_entity.clear()
        self._audit.clear()
        self._counter = 0
        self._ingested = 0

    def _record_audit(
        self,
        cluster: IncidentCluster,
        actor: str,
        action: AuditAction,
        from_value: str,
        to_value: str,
        reason: str = "",
    ) -> None:
        entry = AuditEntry(
            timestamp=datetime.now(timezone.utc),
            cluster_id=cluster.cluster_id,
            actor=actor,
            action=action,
            from_value=from_value,
            to_value=to_value,
            reason=reason,
        )
        cluster.audit_log.append(entry)
        self._audit.append(entry)
        if len(self._audit) > 500:
            self._audit = self._audit[-500:]

    def audit(self, limit: int = 100) -> list[AuditEntry]:
        """Return recent analyst and AI audit entries across clusters, newest first."""
        capped = max(1, min(limit, 500))
        return list(reversed(self._audit[-capped:]))

    def ingest(self, alert: NormalizedAlert) -> tuple[IncidentCluster, bool]:
        """Ingest one alert into an existing sliding-window cluster or create a new one.

        Returns `(cluster, is_new)`. Never drops low-severity or single-event alerts.
        """
        self._ingested += 1
        entity_key, entity_type = resolve_entity(alert)
        now_utc = datetime.now(timezone.utc)

        keys: list[str] = []
        if alert.src_ip and alert.src_ip != "-":
            keys.append(alert.src_ip)
        if self._pivot_dst_ip and alert.dst_ip and alert.dst_ip != "-":
            keys.append(f"dst:{alert.dst_ip}")
        if not alert.src_ip or alert.src_ip == "-":
            keys.append(f"agent:{alert.agent_id}")

        # Single-pass greedy match in priority order (no transitive merging of two existing clusters).
        for key in keys:
            existing_id = self._active_by_entity.get(key)
            if existing_id and existing_id in self._clusters:
                cluster = self._clusters[existing_id]
                if (
                    cluster.status != "Closed"
                    and (alert.timestamp - cluster.last_seen) <= self._window
                ):
                    cluster.alerts.append(alert)
                    cluster.alerts.sort(key=lambda a: a.timestamp)
                    cluster.first_seen = min(cluster.first_seen, alert.timestamp)
                    cluster.last_seen = max(cluster.last_seen, alert.timestamp)
                    cluster.updated_at = now_utc
                    if cluster.triage_result is not None:
                        cluster.triage_stale = True
                    for reg_key in keys:
                        self._active_by_entity[reg_key] = cluster.cluster_id
                    self._rescore(cluster)
                    return cluster, False

        self._counter += 1
        cluster_id = f"INC-{self._counter:04d}"
        cluster = IncidentCluster(
            cluster_id=cluster_id,
            entity_key=entity_key,
            entity_type=entity_type,
            src_ip=alert.src_ip,
            agent_names=[alert.agent_name],
            first_seen=alert.timestamp,
            last_seen=alert.timestamp,
            updated_at=now_utc,
            alert_count=1,
            max_rule_level=alert.rule_level,
            rule_variety=1,
            rba_risk_score=0.0,
            priority_level="Low",
            status="New",
            mitre_tactics=[],
            mitre_ids=[],
            alerts=[alert],
        )
        self._rescore(cluster)
        self._clusters[cluster_id] = cluster
        for reg_key in keys:
            self._active_by_entity[reg_key] = cluster_id
        return cluster, True

    def _rescore(self, cluster: IncidentCluster) -> None:
        """Recompute derived cluster counts, MITRE progression, RBA score, and priority."""
        alerts = cluster.alerts
        cluster.alert_count = len(alerts)
        cluster.max_rule_level = max((a.rule_level for a in alerts), default=0)

        distinct_rules = {a.rule_id for a in alerts}
        cluster.rule_variety = len(distinct_rules)

        tactics: list[str] = []
        seen_tactics: set[str] = set()
        mitre_ids: list[str] = []
        seen_ids: set[str] = set()
        agent_names: list[str] = []
        seen_agents: set[str] = set()

        for alert in alerts:
            if alert.agent_name and alert.agent_name not in seen_agents:
                seen_agents.add(alert.agent_name)
                agent_names.append(alert.agent_name)
            for tactic in alert.mitre_tactics:
                if tactic not in seen_tactics:
                    seen_tactics.add(tactic)
                    tactics.append(tactic)
            for mid in alert.mitre_ids:
                if mid not in seen_ids:
                    seen_ids.add(mid)
                    mitre_ids.append(mid)

        cluster.agent_names = agent_names
        cluster.mitre_tactics = tactics
        cluster.mitre_ids = mitre_ids
        cluster.rba_risk_score = compute_rba(
            cluster.max_rule_level,
            cluster.alert_count,
            cluster.rule_variety,
            seen_tactics,
            weights=self._weights,
        )
        cluster.priority_level = priority_from_score(cluster.rba_risk_score)
        cluster.effective_priority = (
            cluster.priority_override or cluster.priority_level
        )

    def list_clusters(self) -> list[IncidentSummary]:
        """Return all incident summaries ordered by effective priority, RBA score, and recency."""
        ordered = sorted(
            self._clusters.values(),
            key=lambda c: (
                PRIORITY_RANK[c.effective_priority],
                c.rba_risk_score,
                c.last_seen,
            ),
            reverse=True,
        )
        return [c.to_summary() for c in ordered]

    def get(self, cluster_id: str) -> IncidentCluster | None:
        """Fetch a single IncidentCluster with full raw alerts."""
        return self._clusters.get(cluster_id)

    def set_status(
        self,
        cluster_id: str,
        status: TriageStatus,
        actor: str = "Tier-2 SOC Analyst",
    ) -> IncidentSummary | None:
        """Update triage workflow state for a cluster and append an audit trail entry."""
        cluster = self._clusters.get(cluster_id)
        if cluster is None:
            return None
        prev_status = cluster.status
        cluster.status = status
        cluster.updated_at = datetime.now(timezone.utc)
        if prev_status != status:
            self._record_audit(
                cluster,
                actor=actor,
                action="status_change",
                from_value=prev_status,
                to_value=status,
            )
        return cluster.to_summary()

    def set_priority_override(
        self,
        cluster_id: str,
        priority: Priority | None,
        reason: str = "",
        actor: str = "Tier-2 SOC Analyst",
    ) -> IncidentSummary | None:
        """Apply or clear an analyst priority override without altering computed RBA scores."""
        cluster = self._clusters.get(cluster_id)
        if cluster is None:
            return None

        prev_effective = cluster.effective_priority
        cleaned_reason = reason.strip()

        if priority is None:
            had_override = cluster.priority_override is not None
            cluster.priority_override = None
            cluster.override_reason = ""
            cluster.effective_priority = cluster.priority_level
            if had_override:
                self._record_audit(
                    cluster,
                    actor=actor,
                    action="priority_override_cleared",
                    from_value=prev_effective,
                    to_value=cluster.effective_priority,
                    reason=cleaned_reason,
                )
        else:
            cluster.priority_override = priority
            cluster.override_reason = cleaned_reason
            cluster.effective_priority = priority
            self._record_audit(
                cluster,
                actor=actor,
                action="priority_override",
                from_value=prev_effective,
                to_value=priority,
                reason=cleaned_reason,
            )

        cluster.updated_at = datetime.now(timezone.utc)
        return cluster.to_summary()

    def set_triage(
        self, cluster_id: str, triage: LLMTriageResponse
    ) -> IncidentCluster | None:
        """Attach a StateFence-validated AI triage brief to a cluster and record audit."""
        cluster = self._clusters.get(cluster_id)
        if cluster is None:
            return None
        prev = cluster.triage_result.severity if cluster.triage_result else "Pending"
        cluster.triage_result = triage
        cluster.triage_stale = False
        cluster.updated_at = datetime.now(timezone.utc)
        self._record_audit(
            cluster,
            actor=f"{triage.provider}:{triage.model}",
            action="ai_triage",
            from_value=prev,
            to_value=triage.severity,
            reason=triage.incident_title[:160],
        )
        return cluster

    def metrics(self) -> Metrics:
        """Compute live SOC queue metrics using `effective_priority` (override or computed RBA)."""
        clusters = list(self._clusters.values())
        total_clusters = len(clusters)
        active = sum(1 for c in clusters if c.status != "Closed")
        critical = sum(
            1
            for c in clusters
            if c.effective_priority == "Critical" and c.status != "Closed"
        )
        qrr = (
            round((1.0 - (total_clusters / self._ingested)) * 100.0, 1)
            if self._ingested > 0
            else 0.0
        )
        by_priority = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for c in clusters:
            by_priority[c.effective_priority] = (
                by_priority.get(c.effective_priority, 0) + 1
            )

        return Metrics(
            total_ingested_alerts=self._ingested,
            total_clusters=total_clusters,
            active_incidents=active,
            qrr_percent=max(qrr, 0.0),
            critical_incidents=critical,
            by_priority=by_priority,
        )
