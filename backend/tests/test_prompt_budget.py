"""Prompt signature deduplication and token budget enforcement tests (NFR-4)."""

from datetime import datetime, timedelta, timezone
import asyncio

from app.config import Settings
from app.models.schemas import IncidentCluster, NormalizedAlert
from app.services.correlate import CorrelationEngine
from app.services.ingest import load_alerts
from app.services.llm_triage import triage_cluster
from app.services.statefence import build_triage_prompt_report


def test_real_attack_cluster_fits_token_budget() -> None:
    alerts = load_alerts(Settings().DATA_FILE)
    engine = CorrelationEngine(window_minutes=10)
    for alert in alerts:
        engine.ingest(alert)
    top = engine.list_clusters()[0]
    cluster = engine.get(top.cluster_id)
    assert cluster is not None

    report = build_triage_prompt_report(cluster, token_budget=4000)
    assert report.estimated_tokens <= 4000
    assert report.injection_count >= 1
    assert "[REDACTED_INJECTION]" in report.user
    assert report.groups_included == report.groups_total


def test_large_synthetic_cluster_bounded_to_budget() -> None:
    base = datetime(2026, 11, 20, 14, 0, 0, tzinfo=timezone.utc)
    alerts: list[NormalizedAlert] = []
    long_payload = "GET /api/items?" + ("param=value&" * 90)
    for idx in range(400):
        rule_num = 40000 + (idx % 120)
        alerts.append(
            NormalizedAlert(
                alert_id=f"syn-{idx}",
                timestamp=base + timedelta(seconds=idx * 2),
                src_ip="198.51.100.77",
                dst_ip="192.168.56.110",
                agent_id="002",
                agent_name="juiceshop-web01",
                rule_id=str(rule_num),
                rule_level=15 if idx == 50 else (3 + (idx % 8)),
                rule_description=f"Synthetic detection rule {rule_num}",
                mitre_ids=["T1190"] if idx % 10 == 0 else [],
                mitre_tactics=["Initial Access"] if idx % 10 == 0 else [],
                full_log=f"event={idx} " + long_payload[:900],
            )
        )

    cluster = IncidentCluster(
        cluster_id="INC-9999",
        entity_key="198.51.100.77",
        entity_type="src_ip",
        src_ip="198.51.100.77",
        agent_names=["juiceshop-web01"],
        first_seen=alerts[0].timestamp,
        last_seen=alerts[-1].timestamp,
        updated_at=alerts[-1].timestamp,
        alert_count=len(alerts),
        max_rule_level=15,
        rule_variety=120,
        rba_risk_score=75.0,
        priority_level="Critical",
        alerts=alerts,
    )

    report = build_triage_prompt_report(cluster, token_budget=4000)
    assert report.estimated_tokens <= 4000
    assert "omitted to fit" in report.user
    assert report.groups_total == 120
    assert report.groups_included < report.groups_total
    # Protected highest-severity and boundary alerts remain citable
    assert "syn-0" in report.user
    assert "syn-50" in report.user

    settings = Settings(AI_PROVIDER="mock", MOCK_LATENCY_SECONDS=0.0)
    resp = asyncio.run(triage_cluster(cluster, settings))
    assert any("token_budget:" in note for note in resp.guardrail_notes)
