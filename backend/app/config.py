from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    database_url: str
    session_secret: str
    allowed_origins: tuple[str, ...]
    session_hours: int = 12
    max_vault_bytes: int = 5 * 1024 * 1024


def load_settings() -> Settings:
    database_url = os.getenv("ZEROKEY_DATABASE_URL", "sqlite:///./zerokey.db")
    secret = os.getenv("ZEROKEY_SESSION_SECRET", "")
    if not secret:
        secret = "local-development-only-change-this-session-secret"
    origins = os.getenv("ZEROKEY_ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    return Settings(database_url, secret, tuple(x.strip() for x in origins.split(",") if x.strip()))


settings = load_settings()
