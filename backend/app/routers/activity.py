from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..dependencies import AuthContext, current_auth
from ..models import AuditEvent
from ..schemas import ActivityOut

router = APIRouter(prefix="/api/security", tags=["security activity"])


@router.get("/activity", response_model=list[ActivityOut])
def recent_activity(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> list[AuditEvent]:
    return list(db.scalars(select(AuditEvent).where(AuditEvent.user_id == auth.user.id).order_by(AuditEvent.created_at.desc()).limit(30)))
