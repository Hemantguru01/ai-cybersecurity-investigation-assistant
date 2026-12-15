"""Application settings.

All runtime configuration comes from environment variables (prefix ``CIA_``)
or a local ``.env`` file. Secrets (API keys) are never hard-coded and are
never written to logs.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CIA_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # Storage
    data_dir: Path = PROJECT_ROOT / "data" / "runtime"
    db_path: Path | None = None
    models_dir: Path = PROJECT_ROOT / "models"
    index_dir: Path = PROJECT_ROOT / "data" / "index"
    knowledge_dir: Path = PROJECT_ROOT / "knowledge_base"
    config_dir: Path = PROJECT_ROOT / "config"

    # Upload limits
    max_upload_mb: float = 20.0
    max_records_per_file: int = 200_000
    assume_timezone: str = "UTC"

    # API security boundary (local development). If set, every request except
    # /health must carry header X-API-Key with this value.
    api_key: SecretStr | None = None

    # Host names this API answers to, comma-separated. Requests for any other host, or sent by a web page from
    # another site, are refused, so a page open in the user's browser cannot reach the local API.
    allowed_hosts: str = "127.0.0.1,localhost,::1"

    # Backend address used by the Streamlit dashboard.
    dashboard_api_url: str = "http://127.0.0.1:8000"

    # LLM provider: "offline" (deterministic, no LLM) or "anthropic".
    llm_provider: Literal["offline", "anthropic"] = "offline"
    anthropic_model: str = "claude-opus-5-5"
    llm_effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    llm_max_tokens: int = 16000
    llm_timeout_seconds: float = 180.0

    # RAG
    embedding_backend: Literal["sentence-transformers", "hashing"] = "sentence-transformers"
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    rag_top_k: int = Field(default=5, ge=1, le=50)

    # ML
    ml_model_name: str = "isolation_forest"

    @property
    def database_path(self) -> Path:
        return self.db_path or (self.data_dir / "cia.sqlite3")

    def ensure_dirs(self) -> None:
        for p in (self.data_dir, self.models_dir, self.index_dir):
            Path(p).mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()


def load_yaml_config(name: str, config_dir: Path | None = None) -> dict:
    """Load a YAML file from the config directory (e.g. ``detection_rules.yaml``)."""
    base = Path(config_dir) if config_dir else get_settings().config_dir
    path = base / name
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}
