"""Application settings loaded from environment variables and `.env`."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

AIProvider = Literal["mock", "openai", "gemini", "ollama"]


class Settings(BaseSettings):
    """Configuration settings for the SOC Triage Workstation backend."""

    AI_PROVIDER: AIProvider = "mock"

    OPENAI_API_KEY: str = ""
    OPENAI_MODEL: str = "gpt-4o-mini"
    OPENAI_BASE_URL: str = ""

    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.0-flash"
    GEMINI_BASE_URL: str = "https://generativelanguage.googleapis.com/v1beta/openai/"

    OLLAMA_BASE_URL: str = "http://localhost:11434/v1"
    OLLAMA_MODEL: str = "llama3.1"

    LLM_TIMEOUT_SECONDS: float = 60.0
    LLM_MAX_RETRIES: int = 3
    LLM_BACKOFF_BASE_SECONDS: float = 0.5
    LLM_STRICT_SCHEMA: bool = True
    FALLBACK_TO_MOCK: bool = True
    MOCK_LATENCY_SECONDS: float = 0.8
    PROMPT_TOKEN_BUDGET: int = 4000
    PROMPT_LOG_SAMPLE_CHARS: int = 240

    CORRELATION_WINDOW_MINUTES: int = 10
    # Default False: prevents unrelated external attackers hitting a shared VIP/server
    # destination IP from collapsing into one noisy cluster. Enable when aggregating
    # distributed multi-source scans or DDoS targeting the same host.
    CORRELATION_PIVOT_DST_IP: bool = False
    SIMULATION_BASE_INTERVAL_SECONDS: float = 1.0
    REBASE_TIMESTAMPS: bool = True

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"
    DATA_FILE: Path = (
        Path(__file__).resolve().parent.parent / "data" / "sample_wazuh_alerts.json"
    )
    ALERTS_FILE: Path = (
        Path(__file__).resolve().parent.parent / "data" / "sample_wazuh_alerts.json"
    )
    ALERTS_FILE_FOLLOW: bool = False
    SOURCE_POLL_SECONDS: float = 2.0

    WAZUH_INDEXER_URL: str = "https://localhost:9200"
    WAZUH_INDEXER_USER: str = "admin"
    WAZUH_INDEXER_PASSWORD: str = ""
    WAZUH_INDEXER_INDEX: str = "wazuh-alerts-4.x-*"
    INDEXER_PAGE_SIZE: int = 200
    INDEXER_MAX_ALERTS: int = 5000

    WAZUH_API_URL: str = "https://localhost:55000"
    WAZUH_API_USER: str = "wazuh-wui"
    WAZUH_API_PASSWORD: str = ""
    WAZUH_VERIFY_TLS: bool = False
    WAZUH_USE_RECORDED: bool = True
    RECORDED_DIR: Path = Path(__file__).resolve().parent.parent / "data" / "recorded"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def cors_origins(self) -> list[str]:
        """Parse comma-separated CORS origins into a clean list."""
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    def active_model(self) -> str:
        """Return the active model identifier for the configured AI provider."""
        if self.AI_PROVIDER == "mock":
            return "deterministic-mock-v1"
        if self.AI_PROVIDER == "openai":
            return self.OPENAI_MODEL
        if self.AI_PROVIDER == "gemini":
            return self.GEMINI_MODEL
        return self.OLLAMA_MODEL


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
