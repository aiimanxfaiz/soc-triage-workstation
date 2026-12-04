"""Analyst priority override, audit trail, and legacy status alias tests (UR-2)."""

from datetime import timedelta

from fastapi.testclient import TestClient
import pytest

from app.config import get_settings
from app.main import create_app


def test_priority_override_lifecycle_and_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MOCK_LATENCY_SECONDS", "0.0")
    get_settings.cache_clear()
    try:
        app = create_app()
        with TestClient(app) as client:
            client.post("/api/simulation/start", json={"speed": 100, "instant": True})
            incidents = client.get("/api/incidents").json()
            low_idx, low_cluster = next(
                (idx, inc)
                for idx, inc in reversed(list(enumerate(incidents)))
                if inc["priority_level"] == "Low"
            )
            low_id = low_cluster["cluster_id"]
            orig_rba = low_cluster["rba_risk_score"]

            # Status change using legacy alias normalizes to "Under Review"
            legacy_res = client.patch(
                f"/api/incidents/{low_id}/status",
                json={"status": "Investigating"},
            )
            assert legacy_res.status_code == 200
            assert legacy_res.json()["status"] == "Under Review"

            # Reason over 280 characters must be rejected cleanly
            bad_reason = client.patch(
                f"/api/incidents/{low_id}/priority",
                json={"priority": "Critical", "reason": "x" * 281},
            )
            assert bad_reason.status_code == 422

            # Apply manual Critical override to a Low cluster
            over_res = client.patch(
                f"/api/incidents/{low_id}/priority",
                json={"priority": "Critical", "reason": "Confirmed threat hunting lead"},
            )
            assert over_res.status_code == 200
            body = over_res.json()
            assert body["priority_level"] == "Low"
            assert body["rba_risk_score"] == orig_rba
            assert body["priority_override"] == "Critical"
            assert body["effective_priority"] == "Critical"

            # Moves into the Critical band ahead of all High/Medium/Low clusters
            reordered = client.get("/api/incidents").json()
            new_idx = next(i for i, inc in enumerate(reordered) if inc["cluster_id"] == low_id)
            assert new_idx < low_idx
            first_non_critical = next(
                i for i, inc in enumerate(reordered) if inc["effective_priority"] != "Critical"
            )
            assert new_idx < first_non_critical

            # Ingesting another alert on the same entity within delta-t preserves manual override
            cluster_obj = app.state.engine.get(low_id)
            assert cluster_obj is not None
            follow_up = cluster_obj.alerts[0].model_copy(
                update={
                    "alert_id": "extra-low-1",
                    "timestamp": cluster_obj.last_seen + timedelta(minutes=1),
                }
            )
            app.state.engine.ingest(follow_up)
            detail = client.get(f"/api/incidents/{low_id}").json()
            assert detail["priority_override"] == "Critical"
            assert detail["effective_priority"] == "Critical"

            # Clear override -> returns to computed priority order below Critical/Medium clusters
            clear_res = client.patch(
                f"/api/incidents/{low_id}/priority",
                json={"priority": None, "reason": "Verified false positive"},
            )
            assert clear_res.status_code == 200
            cleared = clear_res.json()
            assert cleared["priority_override"] is None
            assert cleared["effective_priority"] == "Low"

            restored = client.get("/api/incidents").json()
            restored_idx = next(
                i for i, inc in enumerate(restored) if inc["cluster_id"] == low_id
            )
            first_low = next(
                i for i, inc in enumerate(restored) if inc["effective_priority"] == "Low"
            )
            assert restored_idx >= first_low

            audit = client.get("/api/audit?limit=20").json()
            actions = [entry["action"] for entry in audit]
            assert "status_change" in actions
            assert "priority_override" in actions
            assert "priority_override_cleared" in actions
    finally:
        get_settings.cache_clear()
