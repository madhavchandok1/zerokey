from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..dependencies import AuthContext, current_auth
from ..models import AuditEvent, User, UserSession, UserSettings, Vault
from ..schemas import LoginIn, PasswordChangeIn, ProfilePatch, RegisterIn, SessionOut, UserOut
from ..security import (
    decrypt_totp_secret, encrypt_totp_secret, hash_password, hash_token,
    new_session_token, new_totp_secret, session_expiry, totp_code,
    verify_password, verify_totp,
)

router = APIRouter(prefix="/api/auth", tags=["authentication"])
_failed_logins: dict[str, deque[float]] = defaultdict(deque)


def _audit(db: Session, user_id: str, action: str) -> None:
    db.add(AuditEvent(user_id=user_id, action=action))


def _issue_session(db: Session, user: User, device_name: str, remember: bool = False) -> SessionOut:
    token = new_session_token()
    expires = session_expiry(24 * 30 if remember else None)
    session = UserSession(
        id=uuid4().hex, user_id=user.id, token_hash=hash_token(token),
        device_name=device_name.strip()[:120] or "This device", expires_at=expires,
    )
    db.add(session)
    db.commit()
    db.refresh(user)
    return SessionOut(access_token=token, expires_at=expires, user=user)


def _rate_limit_key(request: Request, email: str) -> str:
    return f"{request.client.host if request.client else 'unknown'}:{email.lower()}"


def _check_login_limit(key: str) -> None:
    attempts = _failed_logins[key]
    now = time.monotonic()
    while attempts and attempts[0] < now - 900:
        attempts.popleft()
    if len(attempts) >= 8:
        raise HTTPException(status_code=429, detail="Too many sign-in attempts. Try again in 15 minutes.")


@router.post("/register", response_model=SessionOut, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterIn, db: Session = Depends(get_db)) -> SessionOut:
    email = str(payload.email).strip().lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    user = User(id=uuid4().hex, full_name=payload.full_name.strip(), email=email, account_password_hash=hash_password(payload.account_password))
    db.add(user)
    db.flush()
    db.add(Vault(user_id=user.id))
    db.add(UserSettings(user_id=user.id))
    _audit(db, user.id, "account_created")
    db.commit()
    db.refresh(user)
    return _issue_session(db, user, payload.device_name)


@router.post("/login", response_model=SessionOut)
def login(payload: LoginIn, request: Request, db: Session = Depends(get_db)) -> SessionOut:
    email = str(payload.email).strip().lower()
    key = _rate_limit_key(request, email)
    _check_login_limit(key)
    user = db.scalar(select(User).where(User.email == email))
    if not user or not verify_password(user.account_password_hash if user else "", payload.account_password):
        _failed_logins[key].append(time.monotonic())
        raise HTTPException(status_code=401, detail="Email or account password is incorrect")
    if user.mfa_enabled:
        if not payload.totp_code or not user.mfa_secret_encrypted:
            raise HTTPException(status_code=401, detail="A verification code is required", headers={"X-MFA-Required": "true"})
        if not verify_totp(decrypt_totp_secret(user.mfa_secret_encrypted), payload.totp_code):
            _failed_logins[key].append(time.monotonic())
            raise HTTPException(status_code=401, detail="Verification code is incorrect", headers={"X-MFA-Required": "true"})
    _failed_logins.pop(key, None)
    _audit(db, user.id, "signed_in")
    db.commit()
    return _issue_session(db, user, payload.device_name, payload.remember)


@router.get("/me", response_model=UserOut)
def me(auth: AuthContext = Depends(current_auth)) -> User:
    return auth.user


@router.post("/logout", status_code=204, response_class=Response, response_model=None)
def logout(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> Response:
    auth.session.revoked = True
    _audit(db, auth.user.id, "signed_out")
    db.commit()
    return Response(status_code=204)


@router.patch("/profile", response_model=UserOut)
def update_profile(payload: ProfilePatch, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> User:
    email = str(payload.email).strip().lower()
    collision = db.scalar(select(User.id).where(User.email == email, User.id != auth.user.id))
    if collision:
        raise HTTPException(status_code=409, detail="That email is already in use")
    auth.user.full_name = payload.full_name.strip()
    auth.user.email = email
    _audit(db, auth.user.id, "profile_updated")
    db.commit()
    db.refresh(auth.user)
    return auth.user


@router.post("/change-password", status_code=204, response_class=Response, response_model=None)
def change_password(payload: PasswordChangeIn, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> Response:
    if not verify_password(auth.user.account_password_hash, payload.current_password):
        raise HTTPException(status_code=400, detail="Current account password is incorrect")
    auth.user.account_password_hash = hash_password(payload.new_password)
    sessions = db.scalars(select(UserSession).where(UserSession.user_id == auth.user.id, UserSession.revoked.is_(False)))
    for session in sessions:
        if session.id != auth.session.id:
            session.revoked = True
    _audit(db, auth.user.id, "account_password_changed")
    db.commit()
    return Response(status_code=204)


@router.post("/mfa/setup")
def setup_mfa(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict[str, str | bool]:
    secret = new_totp_secret()
    auth.user.mfa_pending_secret_encrypted = encrypt_totp_secret(secret)
    db.commit()
    label = f"ZeroKey:{auth.user.email}"
    uri = f"otpauth://totp/{label}?secret={secret}&issuer=ZeroKey&algorithm=SHA1&digits=6&period=30"
    return {"secret": secret, "provisioning_uri": uri, "enabled": False}


@router.post("/mfa/confirm", status_code=204, response_class=Response, response_model=None)
def confirm_mfa(payload: dict, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> Response:
    code = str(payload.get("code", ""))
    pending = auth.user.mfa_pending_secret_encrypted
    if not pending or not verify_totp(decrypt_totp_secret(pending), code):
        raise HTTPException(status_code=400, detail="Verification code is incorrect")
    auth.user.mfa_secret_encrypted = pending
    auth.user.mfa_pending_secret_encrypted = None
    auth.user.mfa_enabled = True
    _audit(db, auth.user.id, "mfa_enabled")
    db.commit()
    return Response(status_code=204)


@router.post("/mfa/disable", status_code=204, response_class=Response, response_model=None)
def disable_mfa(payload: dict, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> Response:
    current = auth.user.mfa_secret_encrypted
    code = str(payload.get("code", ""))
    if not current or not verify_totp(decrypt_totp_secret(current), code):
        raise HTTPException(status_code=400, detail="Verification code is incorrect")
    auth.user.mfa_secret_encrypted = None
    auth.user.mfa_pending_secret_encrypted = None
    auth.user.mfa_enabled = False
    _audit(db, auth.user.id, "mfa_disabled")
    db.commit()
    return Response(status_code=204)


@router.get("/mfa/status")
def mfa_status(auth: AuthContext = Depends(current_auth)) -> dict[str, bool]:
    return {"enabled": auth.user.mfa_enabled}
