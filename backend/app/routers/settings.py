from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..dependencies import AuthContext, current_auth
from ..models import AuditEvent, UserSettings
from ..schemas import SettingsOut, SettingsPatch

router = APIRouter(prefix="/api/settings", tags=["settings"])


def _get_or_create(db: Session, user_id: str) -> UserSettings:
    row = db.get(UserSettings, user_id)
    if row is None:
        row = UserSettings(user_id=user_id)
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


@router.get("", response_model=SettingsOut)
def get_settings(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> UserSettings:
    return _get_or_create(db, auth.user.id)


@router.patch("", response_model=SettingsOut)
def update_settings(payload: SettingsPatch, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> UserSettings:
    row = _get_or_create(db, auth.user.id)
    for name, value in payload.model_dump(exclude_none=True).items():
        setattr(row, name, value)
    db.add(AuditEvent(user_id=auth.user.id, action="settings_updated"))
    db.commit()
    db.refresh(row)
    return row
