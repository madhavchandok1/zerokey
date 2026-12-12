from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..dependencies import AuthContext, current_auth
from ..models import AuditEvent, UserSession
from ..schemas import DeviceOut

router = APIRouter(prefix="/api/devices", tags=["devices"])


@router.get("", response_model=list[DeviceOut])
def list_devices(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> list[DeviceOut]:
    rows = db.scalars(select(UserSession).where(UserSession.user_id == auth.user.id, UserSession.revoked.is_(False), UserSession.expires_at > datetime.now(timezone.utc)).order_by(UserSession.last_active_at.desc())).all()
    return [DeviceOut(id=row.id, device_name=row.device_name, created_at=row.created_at, last_active_at=row.last_active_at, current=row.id == auth.session.id) for row in rows]


@router.delete("/{device_id}", status_code=204)
def revoke_device(device_id: str, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> Response:
    row = db.scalar(select(UserSession).where(UserSession.id == device_id, UserSession.user_id == auth.user.id, UserSession.revoked.is_(False)))
    if not row:
        raise HTTPException(status_code=404, detail="Device session was not found")
    if row.id == auth.session.id:
        raise HTTPException(status_code=409, detail="Use the sign-out action on this device to end its current session")
    row.revoked = True
    db.add(AuditEvent(user_id=auth.user.id, action="device_revoked"))
    db.commit()
    return Response(status_code=204)
