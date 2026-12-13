from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect, text

from .config import settings
from .database import Base, engine
from . import models  # noqa: F401 - ensures metadata is registered before create_all
from .routers import activity, auth, devices, settings as settings_router, vault


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    # Add the key-envelope field to databases created before record storage.
    with engine.begin() as connection:
        columns = {column["name"] for column in inspect(connection).get_columns("vaults")}
        if "key_envelope_json" not in columns:
            connection.execute(text("ALTER TABLE vaults ADD COLUMN key_envelope_json TEXT"))
        user_columns = {column["name"] for column in inspect(connection).get_columns("users")}
        if "email_verified" not in user_columns:
            # Preserve access for accounts created before email verification existed.
            connection.execute(text("ALTER TABLE users ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT 1"))
    yield
    engine.dispose()


app = FastAPI(title="ZeroKey API", version="1.0.0", description="Zero-knowledge vault service. The API stores client-encrypted vault records.", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.allowed_origins),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["X-MFA-Required", "X-Email-Verification-Required"],
)
app.include_router(auth.router)
app.include_router(vault.router)
app.include_router(settings_router.router)
app.include_router(devices.router)
app.include_router(activity.router)


@app.get("/health", tags=["health"])
def health() -> dict[str, str]:
    return {"status": "ok", "service": "zerokey-api"}
