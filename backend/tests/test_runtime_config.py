"""Runtime configuration API, live RBA rescoring, and secret redaction tests (UR-4)."""

from fastapi.testclient import TestClient
import pytest

from app.config import get_settings
from app.main import create_app
from app.services.correlate import compute_rba
from app.services.runtime_config import RBAWeights


def test_runtime_config_validation_and_live_rescore(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MOCK_LATENCY_SECONDS", "0.0")
    get_settings.cache_clear()
    try:
        app = create_app()
        with TestClient(app) as client:
            bad = client.put("/api/config", json={"window_minutes": 40})
            assert bad.status_code == 422

            client.post("/api/simulation/start", json={"speed": 100, "instant": True})
            before = client.get("/api/incidents").json()[0]

            new_weights = RBAWeights(w_level=3.0, w_count=3.0, w_variety=2.5, w_tactic=5.0)
            upd = client.put(
                "/api/config",
                json={
                    "window_minutes": 15,
                    "rba_weights": new_weights.model_dump(),
                },
            )
            assert upd.status_code == 200
            assert upd.json()["window_minutes"] == 15

            after = client.get("/api/incidents").json()[0]
            expected_score = compute_rba(
                before["max_rule_level"],
                before["alert_count"],
                before["rule_variety"],
                before["mitre_tactics"],
                weights=new_weights,
            )
            assert after["rba_risk_score"] == expected_score
            assert client.get("/api/status").json()["window_minutes"] == 15
    finally:
        get_settings.cache_clear()


def test_api_key_write_only_and_fallback_to_mock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MOCK_LATENCY_SECONDS", "0.0")
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("FALLBACK_TO_MOCK", "true")
    get_settings.cache_clear()
    try:
        app = create_app()
        with TestClient(app) as client:
            # Switching to OpenAI without key triggers fallback to deterministic mock cleanly
            no_key = client.put(
                "/api/config",
                json={"llm_provider": "openai", "llm_model": "gpt-4o-mini"},
            )
            assert no_key.status_code == 200
            assert no_key.json()["api_key_configured"] is False

            client.post("/api/simulation/start", json={"speed": 100, "instant": True})
            cid = client.get("/api/incidents").json()[0]["cluster_id"]
            sum_res = client.post(f"/api/incidents/{cid}/summarize")
            assert sum_res.status_code == 200
            assert sum_res.json()["triage_result"]["provider"] == "mock (fallback)"

            secret = "sk-super-secret-value-12345"
            with_key = client.put(
                "/api/config",
                json={"llm_provider": "openai", "llm_api_key": secret},
            )
            assert with_key.status_code == 200
            assert with_key.json()["api_key_configured"] is True
            assert secret not in with_key.text

            fetched = client.get("/api/config")
            assert fetched.status_code == 200
            assert fetched.json()["api_key_configured"] is True
            assert secret not in fetched.text
    finally:
        get_settings.cache_clear()
