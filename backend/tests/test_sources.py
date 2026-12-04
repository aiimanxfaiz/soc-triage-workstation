"""Offline tests for pluggable telemetry sources (Mock, File tail, Wazuh Indexer + 55000 JWT)."""

import asyncio
import json
from pathlib import Path

from fastapi.testclient import TestClient
import httpx
import pytest

from app.config import Settings, get_settings
from app.main import create_app
from app.services.sources import (
    FileSource,
    IndexerSource,
    SourceError,
    WazuhManagerClient,
    recorded_transport,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
RECORDED_DIR = Settings().RECORDED_DIR


def test_wazuh_manager_jwt_metadata_recorded() -> None:
    transport = recorded_transport(RECORDED_DIR)
    client = WazuhManagerClient(
        base_url="https://localhost:55000",
        user="wazuh-wui",
        password="secret",
        transport=transport,
    )
    info = asyncio.run(client.fetch_metadata())
    assert info.auth_ok is True
    assert info.version == "v4.8.2"
    assert info.name == "wazuh-manager"


def test_wazuh_manager_auth_401_does_not_raise() -> None:
    def _deny(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "Unauthorized"})

    client = WazuhManagerClient(
        base_url="https://localhost:55000",
        user="bad",
        password="bad",
        transport=httpx.MockTransport(_deny),
    )
    info = asyncio.run(client.fetch_metadata())
    assert info.auth_ok is False
    assert info.error is not None


def test_indexer_pagination_recorded_chronological() -> None:
    transport = recorded_transport(RECORDED_DIR)
    indexer = IndexerSource(
        base_url="https://localhost:9200",
        index="wazuh-alerts-4.x-*",
        page_size=25,
        max_alerts=500,
        transport=transport,
    )
    report = asyncio.run(indexer.fetch_all())
    assert len(report.alerts) >= 100
    assert report.rejected == []
    timestamps = [a.timestamp for a in report.alerts]
    assert timestamps == sorted(timestamps)


def test_indexer_fixture_malformed_hit_rejected() -> None:
    fixture_payload = json.loads(
        (FIXTURES_DIR / "indexer_search_page.json").read_text(encoding="utf-8")
    )

    def _page(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=fixture_payload)

    indexer = IndexerSource(
        base_url="https://localhost:9200",
        page_size=10,
        transport=httpx.MockTransport(_page),
    )
    report = asyncio.run(indexer.fetch_all())
    assert len(report.alerts) == 2
    assert len(report.rejected) == 1
    assert report.rejected[0].line_no == 2


def test_indexer_unreachable_raises_source_error() -> None:
    def _fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    indexer = IndexerSource(
        base_url="https://localhost:9200",
        transport=httpx.MockTransport(_fail),
    )
    with pytest.raises(SourceError, match="Wazuh Indexer unreachable"):
        asyncio.run(indexer.fetch_all())


def test_file_source_tail_reads_only_complete_lines(tmp_path: Path) -> None:
    log_path = tmp_path / "alerts.json"
    line1 = json.dumps({"id": "1795181400.1", "timestamp": "2026-11-20T13:30:00Z", "rule": {"id": "1", "level": 3}})
    log_path.write_text(line1 + "\n", encoding="utf-8")

    fs = FileSource(log_path, follow=True)
    initial = fs.load()
    assert len(initial.alerts) == 1

    line2 = json.dumps({"id": "1795181405.2", "timestamp": "2026-11-20T13:30:05Z", "rule": {"id": "2", "level": 5}})
    line3 = json.dumps({"id": "1795181410.3", "timestamp": "2026-11-20T13:30:10Z", "rule": {"id": "3", "level": 7}})
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(line2 + "\n" + line3 + "\n" + '{"id": "partial"')

    delta = fs.read_new()
    assert [a.alert_id for a in delta.alerts] == ["1795181405.2", "1795181410.3"]

    # Finish the partial line
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(', "timestamp": "2026-11-20T13:30:15Z", "rule": {"id": "4", "level": 4}}\n')

    tail = fs.read_new()
    assert [a.alert_id for a in tail.alerts] == ["partial"]


def test_api_source_switch_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MOCK_LATENCY_SECONDS", "0.0")
    monkeypatch.setenv("WAZUH_USE_RECORDED", "true")
    get_settings.cache_clear()
    try:
        app = create_app()
        with TestClient(app) as client:
            res = client.put(
                "/api/source",
                json={"kind": "indexer", "speed": 100, "autostart": True, "instant": True},
            )
            assert res.status_code == 200
            status = res.json()
            assert status["label"] == "WAZUH-INDEXER"
            assert status["recorded"] is True
            assert status["manager"]["version"] == "v4.8.2"
            assert status["last_loaded"] >= 100

            incidents = client.get("/api/incidents").json()
            assert incidents[0]["entity_key"] == "203.0.113.77"

            bad_res = client.put(
                "/api/source",
                json={"kind": "file", "endpoint": "missing.json"},
            )
            assert bad_res.status_code == 400
            # Active source unchanged after validation error
            assert client.get("/api/source").json()["label"] == "WAZUH-INDEXER"
    finally:
        get_settings.cache_clear()
