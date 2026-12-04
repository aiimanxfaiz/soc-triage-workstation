"""Crash-proof Wazuh ingestion and schema normalization tests (FR-2, NFR-6)."""

from datetime import datetime, timezone
import json
from pathlib import Path

from app.models.schemas import UNKNOWN, NormalizedAlert
from app.services.ingest import (
    load_alerts_with_report,
    normalize_wazuh_alert,
    parse_alert_lines,
    parse_alert_text,
)


def _valid_record(alert_id: str = "1795181400.100000") -> dict:
    return {
        "id": alert_id,
        "timestamp": "2026-11-20T13:30:00.000+0000",
        "agent": {"id": "002", "name": "juiceshop-web01", "ip": "192.168.56.110"},
        "rule": {
            "id": "31103",
            "level": 7,
            "description": "SQL injection attempt",
            "firedtimes": 4,
            "groups": ["web", "sql_injection"],
            "mitre": {"id": ["T1190"], "tactic": ["Initial Access"]},
        },
        "decoder": {"name": "web-accesslog"},
        "data": {"srcip": "192.168.56.101", "dstip": "192.168.56.110", "srcuser": "bender"},
        "full_log": "GET /rest/products/search?q=' OR 1=1--",
    }


def test_malformed_ndjson_line_skipped() -> None:
    line1 = json.dumps(_valid_record("1795181400.1"))
    line2 = "{bad-json-here"
    line3 = json.dumps(_valid_record("1795181410.2"))
    report = parse_alert_text(f"{line1}\n{line2}\n{line3}\n")
    assert len(report.alerts) == 2
    assert len(report.rejected) == 1
    assert report.rejected[0].line_no == 2
    assert "Invalid JSON" in report.rejected[0].reason


def test_non_dict_json_line_rejected() -> None:
    line1 = json.dumps(_valid_record("1795181400.1"))
    report = parse_alert_text(f"{line1}\n[1, 2]\n")
    assert len(report.alerts) == 1
    assert len(report.rejected) == 1
    assert report.rejected[0].line_no == 2


def test_missing_id_deterministic_hash() -> None:
    raw = _valid_record()
    del raw["id"]
    first = normalize_wazuh_alert(raw)
    second = normalize_wazuh_alert(raw)
    assert first.alert_id.startswith("gen-")
    assert first.alert_id == second.alert_id
    assert any("missing alert id" in w for w in first.ingest_warnings)


def test_rule_level_clamped_and_coerced() -> None:
    high = normalize_wazuh_alert({**_valid_record(), "rule": {"id": "1", "level": 17}})
    low = normalize_wazuh_alert({**_valid_record(), "rule": {"id": "2", "level": -3}})
    bad = normalize_wazuh_alert({**_valid_record(), "rule": {"id": "3", "level": "abc"}})
    str_num = normalize_wazuh_alert({**_valid_record(), "rule": {"id": "4", "level": "7"}})
    direct = NormalizedAlert(alert_id="direct-1", timestamp=datetime.now(timezone.utc), rule_level=17)

    assert high.rule_level == 16
    assert low.rule_level == 0
    assert bad.rule_level == 0
    assert str_num.rule_level == 7
    assert direct.rule_level == 16


def test_missing_agent_defaults_to_unknown() -> None:
    raw = {"id": "a-1", "timestamp": "2026-11-20T13:30:00Z", "rule": {"id": "10", "level": 3}}
    alert = normalize_wazuh_alert(raw)
    assert alert.agent_id == UNKNOWN
    assert alert.agent_name == UNKNOWN
    assert alert.rule_description == UNKNOWN
    assert alert.src_ip == ""
    assert alert.dst_ip == ""


def test_bad_timestamp_recovers_from_wazuh_id() -> None:
    raw = {"id": "1795181400.1", "timestamp": "not-a-timestamp", "rule": {"id": "10", "level": 5}}
    alert = normalize_wazuh_alert(raw)
    assert alert.timestamp == datetime.fromtimestamp(1795181400.0, tz=timezone.utc)
    assert any("recovered from alert id prefix" in w for w in alert.ingest_warnings)


def test_empty_and_missing_file(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.ndjson"
    empty_file.write_text("", encoding="utf-8")
    empty_report = load_alerts_with_report(empty_file)
    assert empty_report.alerts == []
    assert empty_report.rejected == []

    missing_report = load_alerts_with_report(tmp_path / "does_not_exist.ndjson")
    assert missing_report.alerts == []
    assert len(missing_report.rejected) == 1


def test_mitre_string_and_metadata_fields() -> None:
    raw = {
        "id": "1795181400.55",
        "timestamp": "2026-11-20T13:30:00Z",
        "agent": {"id": "005", "name": "fw-mgmt01"},
        "rule": {
            "id": "550",
            "level": 7,
            "description": "Integrity checksum changed",
            "firedtimes": 11,
            "groups": ["ossec", "syscheck"],
            "mitre": {"id": "T1565", "tactic": "Impact"},
        },
        "decoder": {"name": "syscheck_integrity_changed"},
        "data": {"srcuser": "admin"},
    }
    alert = normalize_wazuh_alert(raw)
    assert alert.mitre_ids == ["T1565"]
    assert alert.mitre_tactics == ["Impact"]
    assert alert.rule_firedtimes == 11
    assert alert.rule_groups == ["ossec", "syscheck"]
    assert alert.decoder_name == "syscheck_integrity_changed"
    assert alert.src_user == "admin"


def test_parse_alert_lines_with_start_line() -> None:
    report = parse_alert_lines(['{"id":"1"}', "{oops}"], start_line=10)
    assert len(report.alerts) == 1
    assert len(report.rejected) == 1
    assert report.rejected[0].line_no == 11
