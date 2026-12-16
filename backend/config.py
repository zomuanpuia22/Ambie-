"""Application configuration and security guardrails for AEGIS // Sentinel."""

from pathlib import Path
from pydantic_settings import BaseSettings


BASE_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = Path(__file__).resolve().parent


class Settings(BaseSettings):
    """Runtime settings configurable via environment variables."""

    app_name: str = "AEGIS // Sentinel Threat Intelligence API"
    app_version: str = "2.0.0"
    db_path: str = str(BACKEND_DIR / "aegis.db")

    # Network probe safety & timeouts (seconds)
    dns_timeout: float = 3.0
    tls_timeout: float = 4.0
    rdap_timeout: float = 4.5
    http_timeout: float = 5.0
    max_redirects: int = 6
    max_html_bytes: int = 262_144  # 256 KB cap for safe DOM inspection
    intel_cache_ttl_seconds: int = 900  # 15 minutes

    # CORS origins (comma-separated or * for hackathon local demo)
    cors_origins: str = "*"

    model_config = {
        "env_prefix": "AEGIS_",
        "extra": "ignore",
    }


settings = Settings()
