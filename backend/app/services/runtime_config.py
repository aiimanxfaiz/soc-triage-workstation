"""Runtime configuration inspection and hot-update service (UR-4)."""

from typing import Optional

from pydantic import BaseModel, Field

from app.config import AIProvider, Settings
from app.models.schemas import RBAWeights
from app.services.correlate import CorrelationEngine


class RuntimeConfig(BaseModel):
    """Sanitized runtime operational configuration exposed to the Settings panel."""

    window_minutes: int = Field(default=10, ge=5, le=30)
    rba_weights: RBAWeights = Field(default_factory=RBAWeights)
    pivot_dst_ip: bool = False
    llm_provider: AIProvider
    llm_model: str
    api_key_configured: bool


class ConfigUpdate(BaseModel):
    """Validated runtime update payload supporting write-only LLM API credentials."""

    window_minutes: Optional[int] = Field(default=None, ge=5, le=30)
    rba_weights: Optional[RBAWeights] = None
    pivot_dst_ip: Optional[bool] = None
    llm_provider: Optional[AIProvider] = None
    llm_model: Optional[str] = None
    llm_api_key: Optional[str] = None


def is_api_key_configured(settings: Settings) -> bool:
    """Return True when the configured LLM provider has credentials (or requires none)."""
    if settings.AI_PROVIDER == "openai":
        return bool(settings.OPENAI_API_KEY.strip())
    if settings.AI_PROVIDER == "gemini":
        return bool(settings.GEMINI_API_KEY.strip())
    return True


def build_runtime_config(
    settings: Settings, engine: CorrelationEngine
) -> RuntimeConfig:
    """Build sanitized runtime configuration without exposing secret API keys."""
    return RuntimeConfig(
        window_minutes=engine.window_minutes,
        rba_weights=engine.weights,
        pivot_dst_ip=engine.pivot_dst_ip,
        llm_provider=settings.AI_PROVIDER,
        llm_model=settings.active_model(),
        api_key_configured=is_api_key_configured(settings),
    )


def apply_update(
    settings: Settings,
    engine: CorrelationEngine,
    update: ConfigUpdate,
) -> RuntimeConfig:
    """Apply validated settings changes to Settings and CorrelationEngine at runtime."""
    if update.llm_provider is not None:
        settings.AI_PROVIDER = update.llm_provider

    if update.llm_model is not None and update.llm_model.strip():
        model_val = update.llm_model.strip()
        if settings.AI_PROVIDER == "openai":
            settings.OPENAI_MODEL = model_val
        elif settings.AI_PROVIDER == "gemini":
            settings.GEMINI_MODEL = model_val
        elif settings.AI_PROVIDER == "ollama":
            settings.OLLAMA_MODEL = model_val

    if update.llm_api_key is not None:
        key_val = update.llm_api_key.strip()
        if settings.AI_PROVIDER == "openai":
            settings.OPENAI_API_KEY = key_val
        elif settings.AI_PROVIDER == "gemini":
            settings.GEMINI_API_KEY = key_val

    engine.configure(
        window_minutes=update.window_minutes,
        weights=update.rba_weights,
        pivot_dst_ip=update.pivot_dst_ip,
    )
    settings.CORRELATION_WINDOW_MINUTES = engine.window_minutes
    return build_runtime_config(settings, engine)
