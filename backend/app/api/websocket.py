"""WebSocket connection hub for live SOC incident queue updates."""

from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder

router = APIRouter()


class ConnectionManager:
    """Tracks connected WebSocket clients and broadcasts JSON-encoded frames."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()

    @property
    def client_count(self) -> int:
        """Number of currently connected WebSocket clients."""
        return len(self._connections)

    async def connect(self, websocket: WebSocket) -> None:
        """Accept and register a new WebSocket connection."""
        await websocket.accept()
        self._connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        """Unregister a WebSocket connection."""
        self._connections.discard(websocket)

    async def broadcast(self, frame: dict[str, Any]) -> None:
        """Send a JSON frame to all connected clients, pruning dropped sockets."""
        if not self._connections:
            return
        encoded = jsonable_encoder(frame)
        dead: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_json(encoded)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


@router.websocket("/ws/triage")
async def triage_websocket(websocket: WebSocket) -> None:
    """Stream initial SNAPSHOT and subsequent real-time triage updates to clients."""
    manager: ConnectionManager = websocket.app.state.ws_manager
    engine = websocket.app.state.engine
    simulation = websocket.app.state.simulation

    await manager.connect(websocket)
    try:
        snapshot = jsonable_encoder(
            {
                "type": "SNAPSHOT",
                "payload": {
                    "incidents": engine.list_clusters(),
                    "metrics": engine.metrics(),
                    "simulation": simulation.state,
                },
            }
        )
        await websocket.send_json(snapshot)

        while True:
            message = await websocket.receive_text()
            if message.strip().lower() == "ping":
                await websocket.send_json({"type": "PONG", "payload": None})
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception:
        manager.disconnect(websocket)
