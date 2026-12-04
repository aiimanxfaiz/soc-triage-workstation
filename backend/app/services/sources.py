"""Pluggable telemetry source adapters for Mock replay, Wazuh files, and Wazuh Indexer.

FYP SPEC DISCREPANCY (FR-1 / Section 1.3):
The FYP specification cites `GET /security/alerts` on the Wazuh Server RESTful API
(`wazuh-apid`, TCP port 55000). In Wazuh 4.x deployments, `wazuh-apid` on port 55000
does not expose an alert-retrieval endpoint; it provides JWT authentication
(`POST /security/user/authenticate`), manager metadata (`GET /manager/info`), agent
management, and `/logtest`. Alerts exceeding rule level 0 are written to
`/var/ossec/logs/alerts/alerts.json` and indexed in the OpenSearch-based Wazuh
Indexer (`wazuh-alerts-4.x-*`, TCP port 9200). Accordingly, `IndexerSource` uses
port 55000 strictly for JWT authentication and manager metadata while querying alert
documents from the Wazuh Indexer `_search` API. Verify against the target Wazuh
version documentation before citing in Chapter 4.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

from app.config import Settings
from app.models.schemas import UNKNOWN, NormalizedAlert
from app.services.ingest import (
    IngestReport,
    RejectedRecord,
    load_alerts_with_report,
    normalize_wazuh_alert,
    parse_alert_lines,
)

SourceKind = Literal["mock", "file", "indexer"]

_SOURCE_LABELS: dict[SourceKind, str] = {
    "mock": "MOCK",
    "file": "WAZUH-FILE",
    "indexer": "WAZUH-INDEXER",
}
_VALID_FILE_SUFFIXES = frozenset({".json", ".ndjson", ".jsonl"})


class SourceError(RuntimeError):
    """Raised when a telemetry source configuration is invalid or unreachable."""


class SourceConfig(BaseModel):
    """Selected telemetry ingestion source kind and endpoint/path."""

    kind: SourceKind = "mock"
    endpoint: str = "deterministic-mock-v1"


class ManagerInfo(BaseModel):
    """Metadata retrieved from wazuh-apid (port 55000) via JWT authentication."""

    version: str = UNKNOWN
    name: str = UNKNOWN
    auth_ok: bool = False
    error: str | None = None


class SourceStatus(BaseModel):
    """Live telemetry source status returned by `/api/source` and `SOURCE_UPDATED` frames."""

    kind: SourceKind
    endpoint: str
    label: str
    recorded: bool = False
    follow: bool = False
    last_loaded: int = 0
    last_rejected: int = 0
    manager: ManagerInfo | None = None
    last_error: str | None = None


class SourceSwitchRequest(BaseModel):
    """Payload for `PUT /api/source` to switch active telemetry ingestion mode."""

    kind: SourceKind
    endpoint: str = ""
    speed: float = Field(default=5.0, gt=0.0, le=100.0)
    autostart: bool = True
    instant: bool = False


class WazuhManagerClient:
    """Async client for `wazuh-apid` port 55000 JWT auth and manager metadata."""

    def __init__(
        self,
        base_url: str,
        user: str,
        password: str,
        verify_tls: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.user = user
        self.password = password
        self.verify_tls = verify_tls
        self.transport = transport

    async def authenticate(self) -> str:
        """Obtain a short-lived JWT from `POST /security/user/authenticate`."""
        async with httpx.AsyncClient(
            base_url=self.base_url,
            verify=self.verify_tls,
            transport=self.transport,
            timeout=10.0,
        ) as client:
            resp = await client.post(
                "/security/user/authenticate",
                auth=(self.user, self.password),
            )
            resp.raise_for_status()
            payload = resp.json()
            return str(payload["data"]["token"])

    async def manager_info(self, token: str) -> ManagerInfo:
        """Query `GET /manager/info` using the Bearer JWT token."""
        async with httpx.AsyncClient(
            base_url=self.base_url,
            verify=self.verify_tls,
            transport=self.transport,
            timeout=10.0,
        ) as client:
            resp = await client.get(
                "/manager/info",
                headers={"Authorization": f"Bearer {token}"},
            )
            resp.raise_for_status()
            payload = resp.json()
            items = payload["data"]["affected_items"]
            item = items[0] if items else {}
            return ManagerInfo(
                version=str(item.get("version") or UNKNOWN),
                name=str(item.get("name") or UNKNOWN),
                auth_ok=True,
                error=None,
            )

    async def fetch_metadata(self) -> ManagerInfo:
        """Fetch manager metadata defensively, returning `auth_ok=False` on any error."""
        try:
            token = await self.authenticate()
            return await self.manager_info(token)
        except Exception as exc:
            return ManagerInfo(
                version=UNKNOWN,
                name=UNKNOWN,
                auth_ok=False,
                error=str(exc),
            )


class IndexerSource:
    """Async paginated reader against Wazuh Indexer (OpenSearch `_search` on port 9200)."""

    def __init__(
        self,
        base_url: str,
        index: str = "wazuh-alerts-4.x-*",
        user: str = "",
        password: str = "",
        verify_tls: bool = False,
        page_size: int = 200,
        max_alerts: int = 5000,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.index = index.strip("/")
        self.user = user
        self.password = password
        self.verify_tls = verify_tls
        self.page_size = max(1, page_size)
        self.max_alerts = max(1, max_alerts)
        self.transport = transport

    async def fetch_all(self) -> IngestReport:
        """Fetch paginated alert hits ordered chronologically and normalize each `_source`."""
        auth = (self.user, self.password) if (self.user or self.password) else None
        raw_hits: list[Any] = []
        search_after: list[Any] | None = None

        try:
            async with httpx.AsyncClient(
                base_url=self.base_url,
                auth=auth,
                verify=self.verify_tls,
                transport=self.transport,
                timeout=15.0,
            ) as client:
                while len(raw_hits) < self.max_alerts:
                    batch_size = min(self.page_size, self.max_alerts - len(raw_hits))
                    body: dict[str, Any] = {
                        "size": batch_size,
                        "sort": [
                            {"timestamp": {"order": "asc"}},
                            {"_id": {"order": "asc"}},
                        ],
                        "query": {"match_all": {}},
                    }
                    if search_after is not None:
                        body["search_after"] = search_after

                    resp = await client.post(f"/{self.index}/_search", json=body)
                    resp.raise_for_status()
                    payload = resp.json()
                    hits = payload.get("hits", {}).get("hits", [])
                    if not hits:
                        break
                    raw_hits.extend(hits)
                    last_sort = hits[-1].get("sort") if isinstance(hits[-1], dict) else None
                    if (
                        len(hits) < batch_size
                        or not last_sort
                        or last_sort == search_after
                    ):
                        break
                    search_after = last_sort
        except httpx.HTTPError as exc:
            raise SourceError(
                f"Wazuh Indexer unreachable at {self.base_url}: {exc}"
            ) from exc
        except (ValueError, KeyError, TypeError) as exc:
            raise SourceError(
                f"Invalid response from Wazuh Indexer at {self.base_url}: {exc}"
            ) from exc

        alerts: list[NormalizedAlert] = []
        rejected: list[RejectedRecord] = []
        for idx, hit in enumerate(raw_hits, start=1):
            src = hit.get("_source") if isinstance(hit, dict) else None
            if not isinstance(src, dict):
                rejected.append(
                    RejectedRecord(
                        line_no=idx,
                        reason="Indexer hit _source was not a JSON object",
                        excerpt=repr(hit)[:120],
                    )
                )
                continue
            try:
                alerts.append(normalize_wazuh_alert(src))
            except Exception as exc:
                rejected.append(
                    RejectedRecord(
                        line_no=idx,
                        reason=f"Normalization failed: {exc}",
                        excerpt=repr(src)[:120],
                    )
                )

        alerts.sort(key=lambda a: a.timestamp)
        return IngestReport(
            alerts=alerts,
            rejected=rejected,
            total_records=len(raw_hits),
        )


class FileSource:
    """Offline batch loader and tailing incremental reader for Wazuh `alerts.json`."""

    def __init__(self, path: Path, follow: bool = False) -> None:
        self.path = path
        self.follow = follow
        self._offset = 0
        self._line_no = 1

    def load(self) -> IngestReport:
        """Load the full file and bookmark byte offset for subsequent incremental tail reads."""
        report = load_alerts_with_report(self.path)
        if self.path.exists():
            try:
                raw_bytes = self.path.read_bytes()
                self._offset = len(raw_bytes)
                self._line_no = len(raw_bytes.splitlines()) + 1
            except OSError:
                self._offset = 0
                self._line_no = 1
        return report

    def read_new(self) -> IngestReport:
        """Read complete newly appended NDJSON lines since the last offset (handles rotation)."""
        if not self.path.exists():
            return IngestReport()

        try:
            size = self.path.stat().st_size
            if size < self._offset:
                self._offset = 0
                self._line_no = 1
            if size == self._offset:
                return IngestReport()

            with self.path.open("rb") as fh:
                fh.seek(self._offset)
                pending = fh.read()
        except OSError:
            return IngestReport()

        last_nl = pending.rfind(b"\n")
        if last_nl == -1:
            return IngestReport()

        complete_bytes = pending[: last_nl + 1]
        self._offset += len(complete_bytes)
        lines = complete_bytes.decode("utf-8", errors="replace").splitlines()
        report = parse_alert_lines(lines, start_line=self._line_no)
        self._line_no += len(lines)
        return report


def recorded_transport(recorded_dir: Path) -> httpx.MockTransport:
    """Build an offline httpx.MockTransport backed by recorded Wazuh API & Indexer fixtures."""
    auth_path = recorded_dir / "manager_authenticate.json"
    info_path = recorded_dir / "manager_info.json"
    alerts_path = recorded_dir / "indexer_wazuh_alerts.ndjson"

    auth_payload = (
        json.loads(auth_path.read_text(encoding="utf-8"))
        if auth_path.exists()
        else {"data": {"token": "recorded-offline-token"}, "error": 0}
    )
    info_payload = (
        json.loads(info_path.read_text(encoding="utf-8"))
        if info_path.exists()
        else {
            "data": {
                "affected_items": [{"version": "v4.8.2", "name": "wazuh-manager"}],
                "total_affected_items": 1,
            },
            "error": 0,
        }
    )

    docs: list[dict[str, Any]] = []
    if alerts_path.exists():
        for idx, line in enumerate(
            alerts_path.read_text(encoding="utf-8", errors="replace").splitlines(),
            start=1,
        ):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped)
            except Exception:
                continue
            if isinstance(rec, dict):
                ts = str(
                    rec.get("timestamp")
                    or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
                )
                rid = str(rec.get("id") or f"rec-{idx}")
                docs.append({"_id": rid, "_source": rec, "sort": [ts, rid]})
    docs.sort(key=lambda item: (str(item["sort"][0]), str(item["sort"][1])))

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path == "/security/user/authenticate":
            return httpx.Response(200, json=auth_payload)
        if request.method == "GET" and path == "/manager/info":
            return httpx.Response(200, json=info_payload)
        if request.method == "POST" and path.endswith("/_search"):
            try:
                body = json.loads(request.content.decode("utf-8") or "{}")
            except Exception:
                body = {}
            size = max(1, int(body.get("size") or 200))
            search_after = body.get("search_after")
            filtered = docs
            if isinstance(search_after, list) and len(search_after) >= 2:
                cursor = (str(search_after[0]), str(search_after[1]))
                filtered = [
                    d
                    for d in docs
                    if (str(d["sort"][0]), str(d["sort"][1])) > cursor
                ]
            page = filtered[:size]
            hits = [
                {
                    "_id": item["_id"],
                    "_index": "wazuh-alerts-4.x-2026.11.20",
                    "_source": item["_source"],
                    "sort": item["sort"],
                }
                for item in page
            ]
            return httpx.Response(
                200,
                json={"hits": {"total": {"value": len(docs)}, "hits": hits}},
            )
        return httpx.Response(404, json={"error": f"No recorded route for {path}"})

    return httpx.MockTransport(_handler)


class SourceManager:
    """Coordinates validation, selection, and loading across Mock, File, and Indexer modes."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._config = SourceConfig(kind="mock", endpoint="deterministic-mock-v1")
        self._file_source: FileSource | None = None
        self._last_loaded = 0
        self._last_rejected = 0
        self._last_manager: ManagerInfo | None = None
        self._last_error: str | None = None

    @property
    def config(self) -> SourceConfig:
        """Current validated source selection."""
        return self._config

    @property
    def file_source(self) -> FileSource | None:
        """Active FileSource instance when source kind is `file`."""
        return self._file_source

    @property
    def status(self) -> SourceStatus:
        """Current operational SourceStatus snapshot."""
        kind = self._config.kind
        return SourceStatus(
            kind=kind,
            endpoint=self._config.endpoint,
            label=_SOURCE_LABELS[kind],
            recorded=kind == "indexer" and self.settings.WAZUH_USE_RECORDED,
            follow=kind == "file" and self.settings.ALERTS_FILE_FOLLOW,
            last_loaded=self._last_loaded,
            last_rejected=self._last_rejected,
            manager=self._last_manager,
            last_error=self._last_error,
        )

    def resolve_file_path(self, endpoint: str) -> Path:
        """Resolve `"alerts.json"` to `ALERTS_FILE` or resolve a custom path safely."""
        cleaned = endpoint.strip()
        if not cleaned or cleaned == "alerts.json":
            return self.settings.ALERTS_FILE
        candidate = Path(cleaned)
        if candidate.is_absolute() or candidate.exists():
            return candidate
        rel_to_backend = self.settings.DATA_FILE.parent.parent / candidate
        if rel_to_backend.exists():
            return rel_to_backend
        return candidate

    def set_source(self, cfg: SourceConfig) -> SourceStatus:
        """Validate a new source configuration without mutating active state on error."""
        if cfg.kind == "mock":
            new_cfg = SourceConfig(kind="mock", endpoint="deterministic-mock-v1")
        elif cfg.kind == "file":
            ep = cfg.endpoint.strip() or "alerts.json"
            resolved = self.resolve_file_path(ep)
            if resolved.suffix.lower() not in _VALID_FILE_SUFFIXES:
                raise SourceError(
                    f"Unsupported alerts file extension for '{ep}'; use .json, .ndjson, or .jsonl"
                )
            if not resolved.is_file():
                raise SourceError(f"Alerts file not found: {resolved}")
            new_cfg = SourceConfig(kind="file", endpoint=ep)
        else:
            ep = cfg.endpoint.strip() or self.settings.WAZUH_INDEXER_URL
            if not ep.startswith(("http://", "https://")):
                raise SourceError(
                    "Wazuh Indexer endpoint must start with http:// or https://"
                )
            new_cfg = SourceConfig(kind="indexer", endpoint=ep)

        self._config = new_cfg
        self._last_error = None
        if new_cfg.kind != "indexer":
            self._last_manager = None
        if new_cfg.kind != "file":
            self._file_source = None
        return self.status

    async def load(self) -> IngestReport:
        """Load alerts from the active source and update SourceStatus telemetry counts."""
        try:
            if self._config.kind == "mock":
                self._file_source = None
                self._last_manager = None
                report = load_alerts_with_report(self.settings.DATA_FILE)
            elif self._config.kind == "file":
                path = self.resolve_file_path(self._config.endpoint)
                fs = FileSource(path, follow=self.settings.ALERTS_FILE_FOLLOW)
                report = fs.load()
                self._file_source = fs
                self._last_manager = None
            else:
                self._file_source = None
                transport = (
                    recorded_transport(self.settings.RECORDED_DIR)
                    if self.settings.WAZUH_USE_RECORDED
                    else None
                )
                mgr_client = WazuhManagerClient(
                    base_url=self.settings.WAZUH_API_URL,
                    user=self.settings.WAZUH_API_USER,
                    password=self.settings.WAZUH_API_PASSWORD,
                    verify_tls=self.settings.WAZUH_VERIFY_TLS,
                    transport=transport,
                )
                self._last_manager = await mgr_client.fetch_metadata()
                idx_client = IndexerSource(
                    base_url=self._config.endpoint,
                    index=self.settings.WAZUH_INDEXER_INDEX,
                    user=self.settings.WAZUH_INDEXER_USER,
                    password=self.settings.WAZUH_INDEXER_PASSWORD,
                    verify_tls=self.settings.WAZUH_VERIFY_TLS,
                    page_size=self.settings.INDEXER_PAGE_SIZE,
                    max_alerts=self.settings.INDEXER_MAX_ALERTS,
                    transport=transport,
                )
                report = await idx_client.fetch_all()
        except SourceError as exc:
            self._last_error = str(exc)
            raise
        except Exception as exc:
            self._last_error = str(exc)
            raise SourceError(f"Failed loading {self._config.kind} source: {exc}") from exc

        self._last_loaded = len(report.alerts)
        self._last_rejected = len(report.rejected)
        self._last_error = None
        return report
