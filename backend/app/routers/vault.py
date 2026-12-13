from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..dependencies import AuthContext, current_auth
from ..models import AuditEvent, Vault, VaultRecord as VaultRecordModel
from ..schemas import EncryptedVaultRecord, VaultKeyEnvelope, VaultMutationOut, VaultRecordBatchIn, VaultRecordBatchOut, VaultRecordPut, VaultRecordsIn, VaultStateOut

router = APIRouter(prefix="/api/vault", tags=["encrypted vault"])


def _vault_for_user(auth: AuthContext, db: Session) -> Vault:
    vault = db.get(Vault, auth.user.id)
    if vault is None:
        vault = Vault(user_id=auth.user.id)
        db.add(vault)
        db.commit()
        db.refresh(vault)
    return vault


def _check_batch(records: list[EncryptedVaultRecord]) -> None:
    ids = [record.id for record in records]
    if len(ids) != len(set(ids)):
        raise HTTPException(status_code=422, detail="Encrypted records contain duplicate IDs")
    encoded_sizes = [len(record.ciphertext.encode("utf-8")) for record in records]
    if any(size > settings.max_record_bytes for size in encoded_sizes):
        raise HTTPException(status_code=413, detail="An encrypted record is too large")
    total = sum(size + len(record.iv) for size, record in zip(encoded_sizes, records))
    if total > settings.max_record_batch_bytes:
        raise HTTPException(status_code=413, detail="Encrypted record batch is too large")


def _record_out(record: VaultRecordModel) -> EncryptedVaultRecord:
    return EncryptedVaultRecord(id=record.record_id, ciphertext=record.ciphertext, iv=record.iv, version=record.version, updated_at=record.updated_at)


@router.get("", response_model=VaultStateOut)
def get_vault(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> VaultStateOut:
    vault = _vault_for_user(auth, db)
    if vault.key_envelope_json:
        key_envelope = VaultKeyEnvelope.model_validate_json(vault.key_envelope_json)
        records = db.query(VaultRecordModel).filter(VaultRecordModel.user_id == auth.user.id).order_by(VaultRecordModel.record_id).all()
        return VaultStateOut(storage_format="records", key_envelope=key_envelope, records=[_record_out(record) for record in records], version=vault.version, updated_at=vault.updated_at)
    return VaultStateOut(storage_format="empty", version=vault.version, updated_at=vault.updated_at)


@router.post("/records/bootstrap", response_model=VaultMutationOut, status_code=status.HTTP_201_CREATED)
def bootstrap_records(payload: VaultRecordsIn, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> VaultMutationOut:
    _check_batch(payload.records)
    vault = _vault_for_user(auth, db)
    existing_count = db.query(VaultRecordModel).filter(VaultRecordModel.user_id == auth.user.id).count()
    if vault.key_envelope_json or existing_count:
        raise HTTPException(status_code=409, detail="A vault is already initialized")
    vault.key_envelope_json = payload.key_envelope.model_dump_json()
    vault.version += 1
    for record in payload.records:
        db.add(VaultRecordModel(user_id=auth.user.id, record_id=record.id, ciphertext=record.ciphertext, iv=record.iv, version=1))
    db.add(AuditEvent(user_id=auth.user.id, action="vault_initialized"))
    db.commit()
    db.refresh(vault)
    return VaultMutationOut(vault_version=vault.version, updated_at=vault.updated_at)


@router.put("/records/batch", response_model=VaultRecordBatchOut)
def save_record_batch(payload: VaultRecordBatchIn, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> VaultRecordBatchOut:
    upsert_ids = [record.id for record in payload.upserts]
    delete_ids = [record.id for record in payload.deletes]
    if len(upsert_ids) != len(set(upsert_ids)) or len(delete_ids) != len(set(delete_ids)) or set(upsert_ids) & set(delete_ids):
        raise HTTPException(status_code=422, detail="A record can only be changed once per batch")
    _check_batch(payload.upserts)
    vault = _vault_for_user(auth, db)
    if not vault.key_envelope_json:
        raise HTTPException(status_code=409, detail="Initialize or migrate the vault before saving records")
    existing = {record_id: db.get(VaultRecordModel, (auth.user.id, record_id)) for record_id in upsert_ids + delete_ids}
    for record in payload.upserts:
        row = existing[record.id]
        if (row is None and record.expected_version is not None) or (row is not None and row.version != record.expected_version):
            raise HTTPException(status_code=409, detail=f"Encrypted record {record.id} changed on another device. Reload and try again.")
        if len(record.ciphertext.encode("utf-8")) > settings.max_record_bytes:
            raise HTTPException(status_code=413, detail="An encrypted record is too large")
    for record in payload.deletes:
        row = existing[record.id]
        if row is not None and record.expected_version is not None and row.version != record.expected_version:
            raise HTTPException(status_code=409, detail=f"Encrypted record {record.id} changed on another device. Reload and try again.")
    for record in payload.upserts:
        row = existing[record.id]
        if row is None:
            row = VaultRecordModel(user_id=auth.user.id, record_id=record.id, ciphertext=record.ciphertext, iv=record.iv, version=1)
            db.add(row)
        else:
            row.ciphertext = record.ciphertext
            row.iv = record.iv
            row.version += 1
    for record in payload.deletes:
        row = existing[record.id]
        if row is not None:
            db.delete(row)
    if payload.upserts or payload.deletes:
        vault.version += 1
        db.add(AuditEvent(user_id=auth.user.id, action="vault_records_updated"))
    db.commit()
    db.refresh(vault)
    rows = [db.get(VaultRecordModel, (auth.user.id, record_id)) for record_id in upsert_ids]
    return VaultRecordBatchOut(records=[_record_out(row) for row in rows if row is not None], vault_version=vault.version)


@router.put("/records/{record_id}", response_model=EncryptedVaultRecord)
def put_record(record_id: str, payload: VaultRecordPut, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> EncryptedVaultRecord:
    if not record_id or len(record_id) > 80 or not record_id.replace("_", "").replace("-", "").isalnum():
        raise HTTPException(status_code=422, detail="Invalid encrypted record ID")
    if len(payload.ciphertext.encode("utf-8")) > settings.max_record_bytes:
        raise HTTPException(status_code=413, detail="Encrypted record is too large")
    vault = _vault_for_user(auth, db)
    if not vault.key_envelope_json:
        raise HTTPException(status_code=409, detail="Initialize or migrate the vault before saving records")
    row = db.get(VaultRecordModel, (auth.user.id, record_id))
    if row is None:
        if payload.expected_version is not None:
            raise HTTPException(status_code=409, detail="This item changed on another device. Reload the vault and try again.")
        row = VaultRecordModel(user_id=auth.user.id, record_id=record_id, ciphertext=payload.ciphertext, iv=payload.iv, version=1)
        db.add(row)
    else:
        if payload.expected_version is not None and row.version != payload.expected_version:
            raise HTTPException(status_code=409, detail="This item changed on another device. Reload the vault and try again.")
        row.ciphertext = payload.ciphertext
        row.iv = payload.iv
        row.version += 1
    vault.version += 1
    db.add(AuditEvent(user_id=auth.user.id, action="vault_record_updated"))
    db.commit()
    db.refresh(row)
    return _record_out(row)


@router.delete("/records/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_record(record_id: str, expected_version: int | None = Query(default=None, ge=1), auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> Response:
    vault = _vault_for_user(auth, db)
    row = db.get(VaultRecordModel, (auth.user.id, record_id))
    if row is None:
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    if expected_version is not None and row.version != expected_version:
        raise HTTPException(status_code=409, detail="This item changed on another device. Reload the vault and try again.")
    db.delete(row)
    vault.version += 1
    db.add(AuditEvent(user_id=auth.user.id, action="vault_record_deleted"))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put("/key-envelope", response_model=VaultMutationOut)
def update_key_envelope(payload: VaultKeyEnvelope, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> VaultMutationOut:
    vault = _vault_for_user(auth, db)
    if not vault.key_envelope_json:
        raise HTTPException(status_code=409, detail="This vault has not been migrated to encrypted records")
    vault.key_envelope_json = payload.model_dump_json()
    vault.version += 1
    db.add(AuditEvent(user_id=auth.user.id, action="vault_key_envelope_updated"))
    db.commit()
    db.refresh(vault)
    return VaultMutationOut(vault_version=vault.version, updated_at=vault.updated_at)


@router.put("/rotate-records", response_model=VaultMutationOut)
def rotate_records(payload: VaultRecordsIn, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> VaultMutationOut:
    _check_batch(payload.records)
    vault = _vault_for_user(auth, db)
    if not vault.key_envelope_json:
        raise HTTPException(status_code=409, detail="This vault has not been migrated to encrypted records")
    if payload.expected_vault_version is not None and payload.expected_vault_version != vault.version:
        raise HTTPException(status_code=409, detail="The vault changed during rotation. Reload it and try again.")
    db.query(VaultRecordModel).filter(VaultRecordModel.user_id == auth.user.id).delete(synchronize_session=False)
    for record in payload.records:
        db.add(VaultRecordModel(user_id=auth.user.id, record_id=record.id, ciphertext=record.ciphertext, iv=record.iv, version=1))
    vault.key_envelope_json = payload.key_envelope.model_dump_json()
    vault.version += 1
    db.add(AuditEvent(user_id=auth.user.id, action="vault_encryption_key_rotated"))
    db.commit()
    db.refresh(vault)
    return VaultMutationOut(vault_version=vault.version, updated_at=vault.updated_at)
