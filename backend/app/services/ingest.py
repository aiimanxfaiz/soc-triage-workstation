"""Wazuh 4.x JSON alert parser, crash-proof normalizer, and async replay stream."""

from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
import asyncio
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from app.models.schemas import UNKNOWN, NormalizedAlert

_TZ_OFFSET_RE = re.compile(r"([+-]\d{2})(\d{2})$")
_EPOCH_FALLBACK = datetime(1970, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class RejectedRecord:
    """Single malformed or unparseable alert entry skipped during ingestion."""

    line_no: int
    reason: str
    excerpt: str


@dataclass
class IngestReport:
    """Structured result of ingesting a batch or stream of raw alert records."""

    alerts: list[NormalizedAlert] = field(default_factory=list)
    rejected: list[RejectedRecord] = field(default_factory=list)
    total_records: int = 0


def _parse_wazuh_timestamp(raw_ts: str) -> datetime:
    """Parse Wazuh ISO-8601 timestamps (e.g., +0000) into tz-aware UTC datetimes."""
    cleaned = raw_ts.strip()
    if not cleaned:
        raise ValueError("empty timestamp")
    normalized = _TZ_OFFSET_RE.sub(r"\1:\2", cleaned)
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _timestamp_from_alert_id(alert_id: str) -> datetime | None:
    """Attempt to recover UTC timestamp from Wazuh epoch-prefixed alert IDs."""
    if not alert_id or alert_id.startswith("gen-"):
        return None
    head = alert_id.split(".", 1)[0].strip()
    if not head:
        return None
    try:
        epoch = float(head)
        if epoch < 0 or epoch > 1e11:
            return None
        return datetime.fromtimestamp(epoch, tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        return None


def _safe_dict(val: Any, name: str, warnings: list[str]) -> dict[str, Any]:
    if isinstance(val, dict):
        return val
    if val is not None:
        warnings.append(f"{name} was not an object; defaulted to empty")
    return {}


def _safe_str_list(val: Any, name: str, warnings: list[str]) -> list[str]:
    if isinstance(val, str):
        stripped = val.strip()
        warnings.append(f"{name} provided as string; wrapped into list")
        return [stripped] if stripped else []
    if isinstance(val, list):
        return [str(item).strip() for item in val if item is not None and str(item).strip()]
    if val is not None:
        warnings.append(f"{name} had invalid type; defaulted to empty list")
    return []


def _safe_int(val: Any, default: int, name: str, warnings: list[str]) -> int:
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        warnings.append(f"{name} was boolean; defaulted to {default}")
        return default
    try:
        return int(float(val))
    except (TypeError, ValueError):
        warnings.append(f"{name} value '{val}' was non-numeric; defaulted to {default}")
        return default


def normalize_wazuh_alert(raw: dict[str, Any]) -> NormalizedAlert:
    """Map a raw Wazuh 4.x JSON record into a canonical NormalizedAlert without raising."""
    warnings: list[str] = []

    rule = _safe_dict(raw.get("rule"), "rule", warnings)
    agent = _safe_dict(raw.get("agent"), "agent", warnings)
    data = _safe_dict(raw.get("data"), "data", warnings)
    decoder = _safe_dict(raw.get("decoder"), "decoder", warnings)
    mitre = _safe_dict(rule.get("mitre"), "rule.mitre", warnings)

    raw_id = raw.get("id")
    if isinstance(raw_id, (str, int, float)) and not isinstance(raw_id, bool) and str(raw_id).strip():
        alert_id = str(raw_id).strip()
    else:
        digest = hashlib.sha1(
            json.dumps(raw, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:12]
        alert_id = f"gen-{digest}"
        warnings.append("missing alert id; generated deterministic hash id")

    raw_ts = raw.get("timestamp")
    timestamp: datetime | None = None
    if isinstance(raw_ts, str) and raw_ts.strip():
        try:
            timestamp = _parse_wazuh_timestamp(raw_ts)
        except Exception:
            warnings.append(f"invalid timestamp '{raw_ts[:40]}'")
    else:
        warnings.append("missing timestamp")

    if timestamp is None:
        recovered = _timestamp_from_alert_id(alert_id)
        if recovered is not None:
            timestamp = recovered
            warnings.append("timestamp recovered from alert id prefix")
        else:
            timestamp = _EPOCH_FALLBACK
            warnings.append("timestamp defaulted to epoch")

    src_ip = str(data.get("srcip") or "").strip() if data.get("srcip") is not None else ""
    dst_ip_raw = data.get("dstip") if data.get("dstip") is not None else agent.get("ip")
    dst_ip = str(dst_ip_raw).strip() if dst_ip_raw is not None else ""
    user_raw = data.get("srcuser") if data.get("srcuser") is not None else data.get("dstuser")
    src_user = str(user_raw).strip() if user_raw is not None else ""

    agent_id_raw = agent.get("id")
    agent_id = str(agent_id_raw).strip() if agent_id_raw is not None and str(agent_id_raw).strip() else UNKNOWN
    if agent_id == UNKNOWN:
        warnings.append("missing agent.id; defaulted to Unknown")

    agent_name_raw = agent.get("name")
    agent_name = str(agent_name_raw).strip() if agent_name_raw is not None and str(agent_name_raw).strip() else UNKNOWN
    if agent_name == UNKNOWN:
        warnings.append("missing agent.name; defaulted to Unknown")

    rule_id_raw = rule.get("id")
    rule_id = str(rule_id_raw).strip() if rule_id_raw is not None and str(rule_id_raw).strip() else UNKNOWN
    if rule_id == UNKNOWN:
        warnings.append("missing rule.id; defaulted to Unknown")

    raw_level = rule.get("level")
    parsed_level = _safe_int(raw_level, 0, "rule.level", warnings)
    clamped_level = max(0, min(16, parsed_level))
    if clamped_level != parsed_level:
        warnings.append(f"rule.level {parsed_level} clamped to {clamped_level}")

    rule_desc_raw = rule.get("description")
    rule_desc = str(rule_desc_raw).strip() if rule_desc_raw is not None and str(rule_desc_raw).strip() else UNKNOWN
    if rule_desc == UNKNOWN:
        warnings.append("missing rule.description; defaulted to Unknown")

    decoder_name_raw = decoder.get("name")
    decoder_name = str(decoder_name_raw).strip() if decoder_name_raw is not None and str(decoder_name_raw).strip() else UNKNOWN

    rule_groups = _safe_str_list(rule.get("groups"), "rule.groups", warnings)
    fired_raw = _safe_int(rule.get("firedtimes"), 0, "rule.firedtimes", warnings)
    rule_firedtimes = max(0, fired_raw)

    mitre_ids = _safe_str_list(mitre.get("id"), "rule.mitre.id", warnings)
    mitre_tactics = _safe_str_list(mitre.get("tactic"), "rule.mitre.tactic", warnings)

    full_log_raw = raw.get("full_log")
    if full_log_raw is not None and str(full_log_raw):
        full_log = str(full_log_raw)
    else:
        full_log = rule_desc

    return NormalizedAlert(
        alert_id=alert_id,
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_user=src_user,
        agent_id=agent_id,
        agent_name=agent_name,
        rule_id=rule_id,
        rule_level=clamped_level,
        rule_description=rule_desc,
        decoder_name=decoder_name,
        rule_groups=rule_groups,
        rule_firedtimes=rule_firedtimes,
        mitre_ids=mitre_ids,
        mitre_tactics=mitre_tactics,
        full_log=full_log,
        raw_event=raw,
        ingest_warnings=warnings,
    )


def parse_alert_lines(
    lines: Iterable[str], start_line: int = 1
) -> IngestReport:
    """Parse line-delimited JSON lines into an IngestReport without crashing on bad rows."""
    alerts: list[NormalizedAlert] = []
    rejected: list[RejectedRecord] = []
    total_records = 0

    for line_no, raw_line in enumerate(lines, start=start_line):
        stripped = raw_line.strip()
        if not stripped:
            continue
        total_records += 1
        try:
            decoded = json.loads(stripped)
        except Exception as exc:
            rejected.append(
                RejectedRecord(
                    line_no=line_no,
                    reason=f"Invalid JSON: {exc}",
                    excerpt=stripped[:120],
                )
            )
            continue

        if not isinstance(decoded, dict):
            rejected.append(
                RejectedRecord(
                    line_no=line_no,
                    reason=f"Expected JSON object, got {type(decoded).__name__}",
                    excerpt=stripped[:120],
                )
            )
            continue

        try:
            alerts.append(normalize_wazuh_alert(decoded))
        except Exception as exc:
            rejected.append(
                RejectedRecord(
                    line_no=line_no,
                    reason=f"Normalization failed: {exc}",
                    excerpt=stripped[:120],
                )
            )

    alerts.sort(key=lambda a: a.timestamp)
    return IngestReport(alerts=alerts, rejected=rejected, total_records=total_records)


def parse_alert_text(content: str) -> IngestReport:
    """Parse JSON-array or NDJSON alert content into an IngestReport."""
    stripped = content.strip()
    if not stripped:
        return IngestReport(alerts=[], rejected=[], total_records=0)

    if stripped.startswith("["):
        try:
            records = json.loads(stripped)
        except Exception as exc:
            return IngestReport(
                alerts=[],
                rejected=[
                    RejectedRecord(
                        line_no=1,
                        reason=f"Invalid JSON array: {exc}",
                        excerpt=stripped[:120],
                    )
                ],
                total_records=1,
            )

        if not isinstance(records, list):
            return IngestReport(
                alerts=[],
                rejected=[
                    RejectedRecord(
                        line_no=1,
                        reason=f"Expected JSON array, got {type(records).__name__}",
                        excerpt=stripped[:120],
                    )
                ],
                total_records=1,
            )

        alerts: list[NormalizedAlert] = []
        rejected: list[RejectedRecord] = []
        for idx, rec in enumerate(records, start=1):
            if not isinstance(rec, dict):
                rejected.append(
                    RejectedRecord(
                        line_no=idx,
                        reason=f"Expected JSON object, got {type(rec).__name__}",
                        excerpt=repr(rec)[:120],
                    )
                )
                continue
            try:
                alerts.append(normalize_wazuh_alert(rec))
            except Exception as exc:
                rejected.append(
                    RejectedRecord(
                        line_no=idx,
                        reason=f"Normalization failed: {exc}",
                        excerpt=repr(rec)[:120],
                    )
                )
        alerts.sort(key=lambda a: a.timestamp)
        return IngestReport(alerts=alerts, rejected=rejected, total_records=len(records))

    return parse_alert_lines(content.splitlines(), start_line=1)


def load_alerts_with_report(path: Path) -> IngestReport:
    """Read an alerts file defensively and return NormalizedAlerts plus rejected record diagnostics."""
    if not path.exists():
        return IngestReport(
            alerts=[],
            rejected=[
                RejectedRecord(
                    line_no=0,
                    reason=f"File not found: {path}",
                    excerpt=str(path)[:120],
                )
            ],
            total_records=0,
        )
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return IngestReport(
            alerts=[],
            rejected=[
                RejectedRecord(
                    line_no=0,
                    reason=f"Read error: {exc}",
                    excerpt=str(path)[:120],
                )
            ],
            total_records=0,
        )
    return parse_alert_text(content)


def load_alerts(path: Path) -> list[NormalizedAlert]:
    """Load line-delimited (NDJSON) or JSON-array Wazuh alerts sorted chronologically."""
    return load_alerts_with_report(path).alerts


def rebase_timestamps(
    alerts: list[NormalizedAlert], now: datetime | None = None
) -> list[NormalizedAlert]:
    """Shift NormalizedAlert timestamps so the latest alert aligns with `now` while keeping raw_event untouched."""
    if not alerts:
        return []
    anchor = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    latest = max(a.timestamp for a in alerts)
    offset = anchor - latest
    return [a.model_copy(update={"timestamp": a.timestamp + offset}) for a in alerts]


async def stream_alerts(
    alerts: list[NormalizedAlert], speed: float = 1.0, base_interval: float = 1.0
) -> AsyncIterator[NormalizedAlert]:
    """Yield alerts sequentially with delay scaled by simulation speed."""
    delay = max(base_interval / max(speed, 0.01), 0.0)
    total = len(alerts)
    for idx, alert in enumerate(alerts):
        yield alert
        if idx < total - 1 and delay > 0:
            await asyncio.sleep(delay)
