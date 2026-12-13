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
    # Allow large encrypted item records such as notes or identities.
    max_record_bytes: int = 5 * 1024 * 1024
    max_record_batch_bytes: int = 100 * 1024 * 1024
    password_reset_webhook_url: str = ""
    password_reset_webhook_secret: str = ""
    email_verification_webhook_url: str = ""
    email_verification_webhook_secret: str = ""


def load_settings() -> Settings:
    database_url = os.getenv("ZEROKEY_DATABASE_URL", "sqlite:///./zerokey.db")
    secret = os.getenv("ZEROKEY_SESSION_SECRET", "")
    if not secret:
        secret = "local-development-only-change-this-session-secret"
    origins = os.getenv("ZEROKEY_ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    return Settings(
        database_url,
        secret,
        tuple(x.strip() for x in origins.split(",") if x.strip()),
        max_record_bytes=int(os.getenv("ZEROKEY_MAX_RECORD_BYTES", str(5 * 1024 * 1024))),
        max_record_batch_bytes=int(os.getenv("ZEROKEY_MAX_RECORD_BATCH_BYTES", str(100 * 1024 * 1024))),
        password_reset_webhook_url=os.getenv("ZEROKEY_PASSWORD_RESET_WEBHOOK_URL", ""),
        password_reset_webhook_secret=os.getenv("ZEROKEY_PASSWORD_RESET_WEBHOOK_SECRET", ""),
        email_verification_webhook_url=os.getenv("ZEROKEY_EMAIL_VERIFICATION_WEBHOOK_URL", ""),
        email_verification_webhook_secret=os.getenv("ZEROKEY_EMAIL_VERIFICATION_WEBHOOK_SECRET", ""),
    )


settings = load_settings()
