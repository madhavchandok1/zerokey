from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..dependencies import AuthContext, current_auth
from ..models import AuditEvent, Vault
from ..schemas import VaultEnvelope, VaultOut

router = APIRouter(prefix="/api/vault", tags=["encrypted vault"])


@router.get("", response_model=VaultOut)
def get_vault(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> VaultOut:
    vault = db.get(Vault, auth.user.id)
    if not vault:
        vault = Vault(user_id=auth.user.id)
        db.add(vault)
        db.commit()
    envelope = VaultEnvelope.model_validate_json(vault.envelope_json) if vault.envelope_json else None
    return VaultOut(envelope=envelope, version=vault.version, updated_at=vault.updated_at)


@router.put("", response_model=VaultOut)
def save_vault(payload: VaultEnvelope, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> VaultOut:
    encoded = payload.model_dump_json()
    if len(encoded.encode("utf-8")) > settings.max_vault_bytes:
        raise HTTPException(status_code=413, detail="Encrypted vault is too large")
    vault = db.get(Vault, auth.user.id)
    if not vault:
        vault = Vault(user_id=auth.user.id)
        db.add(vault)
    vault.envelope_json = encoded
    vault.version += 1
    db.add(AuditEvent(user_id=auth.user.id, action="vault_updated"))
    db.commit()
    db.refresh(vault)
    return VaultOut(envelope=payload, version=vault.version, updated_at=vault.updated_at)
