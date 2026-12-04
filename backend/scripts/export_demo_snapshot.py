"""Export a deterministic offline demo snapshot JSON from the FastAPI backend."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any

from fastapi.encoders import jsonable_encoder
from fastapi.testclient import TestClient

_ENV_OVERRIDES = {
    "AI_PROVIDER": "mock",
    "MOCK_LATENCY_SECONDS": "0",
    "REBASE_TIMESTAMPS": "false",
    "WAZUH_USE_RECORDED": "true",
}


def build_snapshot() -> dict[str, Any]:
    """Run an instant mock replay through FastAPI and export state + WS frames."""
    previous = {k: os.environ.get(k) for k in _ENV_OVERRIDES}
    try:
        for key, value in _ENV_OVERRIDES.items():
            os.environ[key] = value

        from app.config import get_settings
        from app.main import create_app

        get_settings.cache_clear()

        frames: list[dict[str, Any]] = []
        recording = True

        async def _record_broadcast(message: dict[str, Any]) -> None:
            if recording:
                frames.append(jsonable_encoder(message))

        app = create_app()
        with TestClient(app) as client:
            client.app.state.ws_manager.broadcast = _record_broadcast

            sim_res = client.post(
                "/api/simulation/start",
                json={"speed": 1, "instant": True},
            )
            sim_res.raise_for_status()
            recording = False

            config = client.get("/api/config")
            config.raise_for_status()
            source = client.get("/api/source")
            source.raise_for_status()
            status = client.get("/api/status")
            status.raise_for_status()
            metrics = client.get("/api/metrics")
            metrics.raise_for_status()
            simulation = client.get("/api/simulation")
            simulation.raise_for_status()
            incidents_res = client.get("/api/incidents")
            incidents_res.raise_for_status()
            incidents = incidents_res.json()

            clusters: dict[str, dict[str, Any]] = {}
            for summary in incidents:
                cid = summary["cluster_id"]
                detail_res = client.get(f"/api/incidents/{cid}")
                detail_res.raise_for_status()
                prompt_res = client.get(f"/api/incidents/{cid}/prompt")
                prompt_res.raise_for_status()
                triage_res = client.post(f"/api/incidents/{cid}/summarize")
                triage_res.raise_for_status()
                triaged = triage_res.json()
                audit_entries = triaged.get("audit_log") or []
                triage_audit = next(
                    (
                        entry
                        for entry in reversed(audit_entries)
                        if entry.get("action") == "ai_triage"
                    ),
                    None,
                )
                clusters[cid] = {
                    "detail": detail_res.json(),
                    "prompt": prompt_res.json(),
                    "triage_result": triaged.get("triage_result"),
                    "triage_audit": triage_audit,
                }

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "dataset": "sample_wazuh_alerts.json",
            "config": config.json(),
            "source": source.json(),
            "status": status.json(),
            "metrics": metrics.json(),
            "simulation": simulation.json(),
            "incidents": incidents,
            "frames": frames,
            "clusters": clusters,
        }
    finally:
        for key, prev in previous.items():
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev
        from app.config import get_settings

        get_settings.cache_clear()


def main() -> None:
    """Write compact demo snapshot JSON into frontend/public/demo/snapshot.json."""
    root = Path(__file__).resolve().parent.parent.parent
    out_path = root / "frontend" / "public" / "demo" / "snapshot.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    snapshot = build_snapshot()
    out_path.write_text(
        json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False),
        encoding="utf-8",
    )
    print(
        f"Exported {len(snapshot['incidents'])} clusters and {len(snapshot['frames'])} WS frames to {out_path}"
    )


if __name__ == "__main__":
    main()
