"""Tests for the offline GitHub Pages demo snapshot exporter."""

from scripts.export_demo_snapshot import build_snapshot


def test_build_demo_snapshot_frames_and_clusters() -> None:
    snapshot = build_snapshot()

    assert snapshot["dataset"] == "sample_wazuh_alerts.json"
    assert len(snapshot["incidents"]) == 12
    assert len(snapshot["clusters"]) == 12

    frames = snapshot["frames"]
    assert frames[0]["type"] == "SNAPSHOT"
    assert frames[-1]["type"] == "SIMULATION_STATUS"
    assert frames[-1]["payload"]["completed"] is True
    assert len(frames) == 1 + 44 * 3 + 1

    inc_frames = [
        f for f in frames if f["type"] in ("INCIDENT_NEW", "INCIDENT_UPDATED")
    ]
    assert len(inc_frames) == 44

    last_alert_count: dict[str, int] = {}
    for frame in inc_frames:
        payload = frame["payload"]
        last_alert_count[payload["cluster_id"]] = payload["alert_count"]

    for cid, entry in snapshot["clusters"].items():
        assert last_alert_count[cid] == entry["detail"]["alert_count"]
        assert entry["triage_result"] is not None
        assert entry["triage_audit"] is not None
        assert entry["triage_audit"]["action"] == "ai_triage"
