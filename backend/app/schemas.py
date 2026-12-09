from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class RegisterIn(BaseModel):
    full_name: str = Field(min_length=1, max_length=120)
    email: EmailStr
    account_password: str = Field(min_length=12, max_length=256)
    device_name: str = Field(default="This device", max_length=120)


class LoginIn(BaseModel):
    email: EmailStr
    account_password: str = Field(min_length=1, max_length=256)
    device_name: str = Field(default="This device", max_length=120)
    totp_code: str | None = Field(default=None, min_length=6, max_length=8)
    remember: bool = False


class UserOut(BaseModel):
    id: str
    full_name: str
    email: EmailStr
    mfa_enabled: bool
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class SessionOut(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_at: datetime
    user: UserOut


class VaultEnvelope(BaseModel):
    version: Literal[1] = 1
    algorithm: Literal["AES-256-GCM"]
    kdf: Literal["argon2id"]
    kdf_memory_kib: int = Field(ge=8192, le=262144)
    kdf_iterations: int = Field(ge=1, le=10)
    kdf_parallelism: int = Field(ge=1, le=8)
    salt: str = Field(min_length=16, max_length=128)
    wrapped_key: str = Field(min_length=32, max_length=256)
    wrap_iv: str = Field(min_length=12, max_length=64)
    ciphertext: str = Field(max_length=7_000_000)
    vault_iv: str = Field(min_length=12, max_length=64)
    recovery_wrapped_key: str | None = Field(default=None, max_length=256)
    recovery_iv: str | None = Field(default=None, max_length=64)


class VaultOut(BaseModel):
    envelope: VaultEnvelope | None
    version: int
    updated_at: datetime | None


class SettingsOut(BaseModel):
    theme: Literal["light", "dark"]
    density: Literal["comfortable", "compact"]
    auto_lock_minutes: int
    lock_on_inactivity: bool
    clipboard_clear_seconds: int


class SettingsPatch(BaseModel):
    theme: Literal["light", "dark"] | None = None
    density: Literal["comfortable", "compact"] | None = None
    auto_lock_minutes: int | None = Field(default=None, ge=0, le=120)
    lock_on_inactivity: bool | None = None
    clipboard_clear_seconds: int | None = Field(default=None, ge=0, le=600)


class DeviceOut(BaseModel):
    id: str
    device_name: str
    created_at: datetime
    last_active_at: datetime
    current: bool


class ProfilePatch(BaseModel):
    full_name: str = Field(min_length=1, max_length=120)
    email: EmailStr


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class TotpVerifyIn(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class TotpStatusOut(BaseModel):
    enabled: bool
    secret: str | None = None
    provisioning_uri: str | None = None


class ActivityOut(BaseModel):
    id: int
    action: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)
