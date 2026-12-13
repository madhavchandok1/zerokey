from __future__ import annotations

import secrets
import time
import hashlib
import hmac
import logging
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
from uuid import uuid4

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..dependencies import AuthContext, current_auth
from ..models import AuditEvent, EmailVerificationChallenge, MfaRecoveryCode, PasswordResetChallenge, User, UserSession, UserSettings, Vault
from ..schemas import AccountDeleteIn, EmailVerificationConfirmIn, EmailVerificationRequestIn, EmailVerificationStartOut, LoginIn, MfaSetupIn, PasswordChangeIn, PasswordResetConfirmIn, PasswordResetRequestIn, ProfilePatch, RegisterIn, SessionOut, TotpVerifyIn, UserOut
from ..security import (
    decrypt_totp_secret, encrypt_totp_secret, hash_password, hash_token,
    new_session_token, new_totp_secret, session_expiry, totp_code,
    verify_password, verify_totp,
)

router = APIRouter(prefix="/api/auth", tags=["authentication"])
_failed_logins: dict[str, deque[float]] = defaultdict(deque)
_password_reset_requests: dict[str, deque[float]] = defaultdict(deque)
_email_verification_requests: dict[str, deque[float]] = defaultdict(deque)
logger = logging.getLogger(__name__)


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


def _check_password_reset_limit(key: str) -> None:
    requests = _password_reset_requests[key]
    now = time.monotonic()
    while requests and requests[0] < now - 3600:
        requests.popleft()
    if len(requests) >= 4:
        raise HTTPException(status_code=429, detail="Too many reset attempts. Try again in an hour.")
    requests.append(now)


def _check_email_verification_limit(key: str) -> None:
    requests = _email_verification_requests[key]
    now = time.monotonic()
    while requests and requests[0] < now - 3600:
        requests.popleft()
    if len(requests) >= 5:
        raise HTTPException(status_code=429, detail="Too many verification requests. Try again later.")
    requests.append(now)


def _password_reset_code_hash(code: str) -> str:
    return hmac.new(settings.session_secret.encode(), code.encode(), hashlib.sha256).hexdigest()


def _email_verification_code_hash(code: str) -> str:
    return hmac.new(settings.session_secret.encode(), f"email-verification:{code}".encode(), hashlib.sha256).hexdigest()


def _send_email_verification(user: User, db: Session) -> bool:
    challenge = db.get(EmailVerificationChallenge, user.id)
    now = datetime.now(timezone.utc)
    code = f"{secrets.randbelow(1_000_000):06d}"
    if challenge:
        db.delete(challenge)
        db.flush()
    challenge = EmailVerificationChallenge(
        user_id=user.id,
        code_hash=_email_verification_code_hash(code),
        expires_at=now + timedelta(minutes=10),
        attempts=0,
    )
    db.add(challenge)
    db.commit()
    webhook_url = settings.email_verification_webhook_url
    if not webhook_url:
        logger.warning("Email verification webhook is not configured")
        return False
    headers = {"Content-Type": "application/json"}
    webhook_secret = settings.email_verification_webhook_secret or settings.password_reset_webhook_secret
    if webhook_secret:
        headers["X-ZeroKey-Webhook-Secret"] = webhook_secret
    try:
        response = httpx.post(
            webhook_url,
            json={"event": "account_email_verification", "email": user.email, "full_name": user.full_name, "code": code, "expires_in_minutes": 10},
            headers=headers,
            timeout=8,
        )
        response.raise_for_status()
    except httpx.HTTPError:
        logger.warning("Email verification webhook delivery failed")
        return False
    _audit(db, user.id, "email_verification_code_sent")
    db.commit()
    return True


@router.post("/register", response_model=EmailVerificationStartOut, status_code=status.HTTP_202_ACCEPTED)
def register(payload: RegisterIn, request: Request, db: Session = Depends(get_db)) -> dict[str, object]:
    email = str(payload.email).strip().lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    _check_email_verification_limit(request.client.host if request.client else "unknown")
    user = User(id=uuid4().hex, full_name=payload.full_name.strip(), email=email, account_password_hash=hash_password(payload.account_password), email_verified=False)
    db.add(user)
    db.flush()
    db.add(Vault(user_id=user.id))
    db.add(UserSettings(user_id=user.id))
    _audit(db, user.id, "account_created")
    db.commit()
    delivery_sent = _send_email_verification(user, db)
    return {"email": email, "delivery_sent": delivery_sent, "message": "Your account is ready. Verify your email to continue."}


@router.post("/email-verification/request", status_code=status.HTTP_202_ACCEPTED)
def request_email_verification(payload: EmailVerificationRequestIn, request: Request, db: Session = Depends(get_db)) -> dict[str, str]:
    email = str(payload.email).strip().lower()
    _check_email_verification_limit(_rate_limit_key(request, email))
    user = db.scalar(select(User).where(User.email == email))
    if user and not user.email_verified:
        _send_email_verification(user, db)
    return {"message": "If this email belongs to an account that still needs verification, a fresh code has been sent."}


@router.post("/email-verification/resend", status_code=status.HTTP_202_ACCEPTED)
def resend_email_verification(request: Request, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict[str, str]:
    if auth.user.email_verified:
        raise HTTPException(status_code=409, detail="This email address is already verified.")
    _check_email_verification_limit(_rate_limit_key(request, auth.user.email))
    _send_email_verification(auth.user, db)
    return {"message": "A fresh verification code has been sent."}


@router.post("/email-verification/confirm", status_code=status.HTTP_204_NO_CONTENT, response_class=Response, response_model=None)
def confirm_email_verification(payload: EmailVerificationConfirmIn, request: Request, db: Session = Depends(get_db)) -> Response:
    email = str(payload.email).strip().lower()
    _check_login_limit(f"email-verification-confirm:{_rate_limit_key(request, email)}")
    user = db.scalar(select(User).where(User.email == email))
    challenge = db.get(EmailVerificationChallenge, user.id) if user else None
    if not user or user.email_verified or not challenge:
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired.")
    expires_at = challenge.expires_at if challenge.expires_at.tzinfo else challenge.expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= datetime.now(timezone.utc) or challenge.attempts >= 5:
        db.delete(challenge)
        db.commit()
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired.")
    if not hmac.compare_digest(challenge.code_hash, _email_verification_code_hash(payload.code)):
        challenge.attempts += 1
        db.commit()
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired.")
    user.email_verified = True
    db.delete(challenge)
    _audit(db, user.id, "email_verified")
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/login", response_model=SessionOut)
def login(payload: LoginIn, request: Request, db: Session = Depends(get_db)) -> SessionOut:
    email = str(payload.email).strip().lower()
    key = _rate_limit_key(request, email)
    _check_login_limit(key)
    user = db.scalar(select(User).where(User.email == email))
    if not user or not verify_password(user.account_password_hash if user else "", payload.account_password):
        _failed_logins[key].append(time.monotonic())
        raise HTTPException(status_code=401, detail="Email or account password is incorrect")
    if not user.email_verified:
        raise HTTPException(status_code=403, detail="Verify your email address before signing in.", headers={"X-Email-Verification-Required": "true"})
    if user.mfa_enabled:
        if not payload.totp_code and not payload.recovery_code:
            raise HTTPException(status_code=401, detail="A verification code is required", headers={"X-MFA-Required": "true"})
        valid_totp = bool(payload.totp_code and user.mfa_secret_encrypted and verify_totp(decrypt_totp_secret(user.mfa_secret_encrypted), payload.totp_code))
        recovery_used = False
        if not valid_totp and payload.recovery_code:
            recovery_hash = hash_token(payload.recovery_code.replace("-", "").strip().upper())
            consumed = db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id, MfaRecoveryCode.code_hash == recovery_hash))
            recovery_used = consumed.rowcount == 1
        if not valid_totp and not recovery_used:
            _failed_logins[key].append(time.monotonic())
            raise HTTPException(status_code=401, detail="Verification code is incorrect", headers={"X-MFA-Required": "true"})
        if recovery_used:
            _audit(db, user.id, "mfa_recovery_code_used")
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
    if email != auth.user.email:
        raise HTTPException(status_code=400, detail="Your sign-in email cannot be changed here.")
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


@router.delete("/account", status_code=204, response_class=Response, response_model=None)
def delete_account(payload: AccountDeleteIn, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> Response:
    if not verify_password(auth.user.account_password_hash, payload.current_password):
        raise HTTPException(status_code=400, detail="Current account password is incorrect")
    # All user-owned tables have cascading foreign keys; this removes the account,
    # encrypted vault records, sessions, preferences, and verification/security data.
    db.delete(auth.user)
    db.commit()
    return Response(status_code=204)


@router.post("/password-reset/request", status_code=202)
def request_password_reset(payload: PasswordResetRequestIn, request: Request, db: Session = Depends(get_db)) -> dict[str, str]:
    if not settings.password_reset_webhook_url:
        raise HTTPException(status_code=503, detail="Password reset delivery is not configured yet. Contact your ZeroKey administrator.")
    _check_password_reset_limit(request.client.host if request.client else "unknown")
    email = str(payload.email).strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if not user:
        return {"message": "If an account exists for that email, a reset code will be sent."}

    code = f"{secrets.randbelow(1_000_000):06d}"
    challenge = db.get(PasswordResetChallenge, user.id)
    if challenge:
        db.delete(challenge)
        db.flush()
    db.add(PasswordResetChallenge(
        user_id=user.id,
        code_hash=_password_reset_code_hash(code),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        attempts=0,
    ))
    db.commit()
    headers = {"Content-Type": "application/json"}
    if settings.password_reset_webhook_secret:
        headers["X-ZeroKey-Webhook-Secret"] = settings.password_reset_webhook_secret
    try:
        response = httpx.post(
            settings.password_reset_webhook_url,
            json={"event": "account_password_reset", "email": email, "code": code, "expires_in_minutes": 10},
            headers=headers,
            timeout=8,
        )
        response.raise_for_status()
    except httpx.HTTPError:
        db.delete(challenge)
        db.commit()
        logger.warning("Account password reset webhook delivery failed")
    return {"message": "If an account exists for that email, a reset code will be sent."}


@router.post("/password-reset/confirm", status_code=204, response_class=Response, response_model=None)
def confirm_password_reset(payload: PasswordResetConfirmIn, request: Request, db: Session = Depends(get_db)) -> Response:
    _check_login_limit(f"password-reset-confirm:{request.client.host if request.client else 'unknown'}")
    email = str(payload.email).strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if not user:
        raise HTTPException(status_code=400, detail="Reset code is invalid or expired")
    challenge = db.get(PasswordResetChallenge, user.id)
    if not challenge:
        raise HTTPException(status_code=400, detail="Reset code is invalid or expired")
    expiry = challenge.expires_at if challenge.expires_at.tzinfo else challenge.expires_at.replace(tzinfo=timezone.utc)
    if expiry <= datetime.now(timezone.utc) or challenge.attempts >= 5:
        db.delete(challenge)
        db.commit()
        raise HTTPException(status_code=400, detail="Reset code is invalid or expired")
    if not hmac.compare_digest(challenge.code_hash, _password_reset_code_hash(payload.code)):
        challenge.attempts += 1
        db.commit()
        raise HTTPException(status_code=400, detail="Reset code is invalid or expired")

    user.account_password_hash = hash_password(payload.new_password)
    db.delete(challenge)
    for session in db.scalars(select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked.is_(False))):
        session.revoked = True
    _audit(db, user.id, "account_password_reset")
    db.commit()
    return Response(status_code=204)


@router.post("/mfa/setup")
def setup_mfa(payload: MfaSetupIn, request: Request, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict[str, str | bool]:
    limit_key = _rate_limit_key(request, auth.user.email)
    _check_login_limit(limit_key)
    if auth.user.mfa_enabled:
        raise HTTPException(status_code=409, detail="Authenticator app protection is already enabled")
    if not verify_password(auth.user.account_password_hash, payload.current_password):
        _failed_logins[limit_key].append(time.monotonic())
        raise HTTPException(status_code=400, detail="Account password is incorrect")
    _failed_logins.pop(limit_key, None)
    secret = new_totp_secret()
    auth.user.mfa_pending_secret_encrypted = encrypt_totp_secret(secret)
    db.commit()
    label = quote(f"ZeroKey:{auth.user.email}", safe=":")
    uri = f"otpauth://totp/{label}?secret={secret}&issuer=ZeroKey&algorithm=SHA1&digits=6&period=30"
    return {"secret": secret, "provisioning_uri": uri, "enabled": False}


@router.post("/mfa/cancel", status_code=204, response_class=Response, response_model=None)
def cancel_mfa_setup(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> Response:
    if not auth.user.mfa_enabled:
        auth.user.mfa_pending_secret_encrypted = None
        db.commit()
    return Response(status_code=204)


@router.post("/mfa/confirm")
def confirm_mfa(payload: TotpVerifyIn, request: Request, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict[str, list[str]]:
    limit_key = _rate_limit_key(request, auth.user.email)
    _check_login_limit(limit_key)
    code = payload.code
    pending = auth.user.mfa_pending_secret_encrypted
    if not pending or not verify_totp(decrypt_totp_secret(pending), code):
        _failed_logins[limit_key].append(time.monotonic())
        raise HTTPException(status_code=400, detail="Verification code is incorrect")
    _failed_logins.pop(limit_key, None)
    auth.user.mfa_secret_encrypted = pending
    auth.user.mfa_pending_secret_encrypted = None
    auth.user.mfa_enabled = True
    recovery_codes = [secrets.token_hex(10).upper() for _ in range(10)]
    for recovery_code in recovery_codes:
        db.add(MfaRecoveryCode(user_id=auth.user.id, code_hash=hash_token(recovery_code)))
    _audit(db, auth.user.id, "mfa_enabled")
    db.commit()
    return {"recovery_codes": recovery_codes}


@router.post("/mfa/disable", status_code=204, response_class=Response, response_model=None)
def disable_mfa(payload: dict, request: Request, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> Response:
    limit_key = _rate_limit_key(request, auth.user.email)
    _check_login_limit(limit_key)
    current = auth.user.mfa_secret_encrypted
    code = str(payload.get("code", ""))
    valid_totp = bool(current and code and verify_totp(decrypt_totp_secret(current), code))
    recovery_code = str(payload.get("recovery_code", ""))
    recovery_used = False
    if not valid_totp and recovery_code:
        recovery_hash = hash_token(recovery_code.replace("-", "").strip().upper())
        consumed = db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == auth.user.id, MfaRecoveryCode.code_hash == recovery_hash))
        recovery_used = consumed.rowcount == 1
    if not valid_totp and not recovery_used:
        _failed_logins[limit_key].append(time.monotonic())
        raise HTTPException(status_code=400, detail="Verification code is incorrect")
    _failed_logins.pop(limit_key, None)
    auth.user.mfa_secret_encrypted = None
    auth.user.mfa_pending_secret_encrypted = None
    auth.user.mfa_enabled = False
    db.query(MfaRecoveryCode).filter(MfaRecoveryCode.user_id == auth.user.id).delete(synchronize_session=False)
    _audit(db, auth.user.id, "mfa_disabled")
    db.commit()
    return Response(status_code=204)


@router.get("/mfa/status")
def mfa_status(auth: AuthContext = Depends(current_auth)) -> dict[str, bool]:
    return {"enabled": auth.user.mfa_enabled}
