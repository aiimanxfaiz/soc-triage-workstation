"""FastAPI application entrypoint, lifespan wiring, CORS, and WebSocket/REST routers."""

from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as api_router
from app.api.websocket import ConnectionManager, router as ws_router
from app.config import get_settings
from app.services.correlate import CorrelationEngine
from app.services.simulation import SimulationController
from app.services.sources import SourceManager


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize correlation engine, WebSocket hub, source manager, and simulation controller."""
    settings = get_settings()
    engine = CorrelationEngine(
        window_minutes=settings.CORRELATION_WINDOW_MINUTES,
        pivot_dst_ip=settings.CORRELATION_PIVOT_DST_IP,
    )
    ws_manager = ConnectionManager()
    sources = SourceManager(settings=settings)
    simulation = SimulationController(
        engine=engine, manager=ws_manager, settings=settings, sources=sources
    )

    app.state.settings = settings
    app.state.engine = engine
    app.state.ws_manager = ws_manager
    app.state.sources = sources
    app.state.simulation = simulation

    try:
        yield
    finally:
        await simulation.stop(silent=True)


def create_app() -> FastAPI:
    """Build and configure the FastAPI SOC Triage Workstation application."""
    settings = get_settings()
    application = FastAPI(
        title="SOC Alert Triage Workstation API",
        version="1.0.0",
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.include_router(api_router)
    application.include_router(ws_router)
    return application


app = create_app()
