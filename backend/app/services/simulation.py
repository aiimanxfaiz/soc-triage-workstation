"""Asynchronous Wazuh telemetry ingestion controller for Mock, File, and Indexer sources."""

from datetime import datetime, timezone
import asyncio
from typing import TYPE_CHECKING

from app.config import Settings
from app.models.schemas import NormalizedAlert, SimulationState
from app.services.correlate import CorrelationEngine
from app.services.ingest import rebase_timestamps, stream_alerts
from app.services.sources import SourceManager

if TYPE_CHECKING:
    from app.api.websocket import ConnectionManager


class SimulationController:
    """Manages loading/streaming telemetry from the active SourceManager into CorrelationEngine."""

    def __init__(
        self,
        engine: CorrelationEngine,
        manager: "ConnectionManager",
        settings: Settings,
        sources: SourceManager,
    ) -> None:
        self.engine = engine
        self.manager = manager
        self.settings = settings
        self.sources = sources
        self.state = SimulationState()
        self._task: asyncio.Task[None] | None = None

    async def start(
        self, speed: float = 1.0, instant: bool = False
    ) -> SimulationState:
        """Reset the queue and replay alerts from the configured telemetry source."""
        await self.stop(silent=True)
        report = await self.sources.load()
        self.engine.reset()

        alerts = report.alerts
        if self.settings.REBASE_TIMESTAMPS:
            alerts = rebase_timestamps(alerts)

        self.state = SimulationState(
            running=True,
            speed=speed,
            processed=0,
            total=len(alerts),
            rejected=len(report.rejected),
            started_at=datetime.now(timezone.utc),
            completed=False,
        )

        # Push an immediate reset snapshot so connected dashboards clear cleanly
        await self.manager.broadcast(
            {
                "type": "SNAPSHOT",
                "payload": {
                    "incidents": self.engine.list_clusters(),
                    "metrics": self.engine.metrics(),
                    "simulation": self.state,
                },
            }
        )

        if instant:
            for alert in alerts:
                await self._process_alert(alert)
            self.state.running = False
            self.state.completed = True
            await self.manager.broadcast(
                {"type": "SIMULATION_STATUS", "payload": self.state}
            )
            return self.state

        self._task = asyncio.create_task(self._run_stream(alerts, speed))
        return self.state

    async def _run_stream(
        self, alerts: list[NormalizedAlert], speed: float
    ) -> None:
        """Background task streaming alerts into the engine and broadcasting WS updates."""
        try:
            async for alert in stream_alerts(
                alerts,
                speed=speed,
                base_interval=self.settings.SIMULATION_BASE_INTERVAL_SECONDS,
            ):
                await self._process_alert(alert)

            follow_mode = (
                self.sources.config.kind == "file"
                and self.settings.ALERTS_FILE_FOLLOW
                and self.sources.file_source is not None
            )
            if not follow_mode:
                self.state.completed = True
            else:
                poll_interval = max(self.sources.settings.SOURCE_POLL_SECONDS, 0.2)
                while True:
                    await asyncio.sleep(poll_interval)
                    fs = self.sources.file_source
                    if fs is None:
                        break
                    delta = fs.read_new()
                    if not delta.alerts:
                        continue
                    batch = (
                        rebase_timestamps(delta.alerts)
                        if self.settings.REBASE_TIMESTAMPS
                        else delta.alerts
                    )
                    self.state.total += len(batch)
                    self.state.rejected += len(delta.rejected)
                    for alert in batch:
                        await self._process_alert(alert)
        except asyncio.CancelledError:
            raise
        finally:
            self.state.running = False
            await self.manager.broadcast(
                {"type": "SIMULATION_STATUS", "payload": self.state}
            )

    async def _process_alert(self, alert: NormalizedAlert) -> None:
        """Ingest one alert and push INCIDENT_NEW/UPDATED, METRICS_UPDATED, and SIMULATION_STATUS."""
        cluster, is_new = self.engine.ingest(alert)
        self.state.processed += 1
        event_type = "INCIDENT_NEW" if is_new else "INCIDENT_UPDATED"
        await self.manager.broadcast(
            {"type": event_type, "payload": cluster.to_summary()}
        )
        await self.manager.broadcast(
            {"type": "METRICS_UPDATED", "payload": self.engine.metrics()}
        )
        await self.manager.broadcast(
            {"type": "SIMULATION_STATUS", "payload": self.state}
        )

    async def stop(self, silent: bool = False) -> SimulationState:
        """Cancel an active telemetry replay task if running."""
        if self._task is not None and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None
        self.state.running = False
        if not silent:
            await self.manager.broadcast(
                {"type": "SIMULATION_STATUS", "payload": self.state}
            )
        return self.state

    async def reset(self) -> SimulationState:
        """Stop any active replay, clear all correlated clusters, and broadcast an empty SNAPSHOT."""
        await self.stop(silent=True)
        self.engine.reset()
        self.state = SimulationState()
        await self.manager.broadcast(
            {
                "type": "SNAPSHOT",
                "payload": {
                    "incidents": self.engine.list_clusters(),
                    "metrics": self.engine.metrics(),
                    "simulation": self.state,
                },
            }
        )
        return self.state
