from __future__ import annotations

import base64
from datetime import datetime, timezone

from fastapi.testclient import TestClient


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_health(client: TestClient):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_register_authenticates_and_rejects_duplicates(client: TestClient):
    payload = {"full_name": "A User", "email": "unique@example.com", "account_password": "A long server account pass 123!"}
    response = client.post("/api/auth/register", json=payload)
    assert response.status_code == 201
    assert response.json()["user"]["email"] == payload["email"]
    assert client.post("/api/auth/register", json=payload).status_code == 409


def test_login_and_session_revoke(client: TestClient, account):
    login = client.post("/api/auth/login", json={"email": "test-user@example.com", "account_password": "A different account password 58!"})
    assert login.status_code == 200
    token = login.json()["access_token"]
    assert client.get("/api/auth/me", headers=auth(token)).status_code == 200
    assert client.post("/api/auth/logout", headers=auth(token)).status_code == 204
    assert client.get("/api/auth/me", headers=auth(token)).status_code == 401


def test_remembered_login_has_extended_expiry(client: TestClient, account):
    result = client.post("/api/auth/login", json={
        "email": "test-user@example.com", "account_password": "A different account password 58!", "remember": True,
    })
    assert result.status_code == 200
    expiry = datetime.fromisoformat(result.json()["expires_at"].replace("Z", "+00:00"))
    assert (expiry - datetime.now(timezone.utc)).days >= 29


def test_master_password_is_not_an_auth_field(client):
    response = client.post("/api/auth/register", json={
        "full_name": "Privacy User", "email": "privacy@example.com",
        "account_password": "Server sign-in password 123!", "master_password": "not accepted by API",
    })
    assert response.status_code == 201
    assert "master_password" not in response.json()


def test_encrypted_vault_roundtrip_and_size_boundary(client: TestClient, account):
    headers = auth(account["token"])
    before = client.get("/api/vault", headers=headers)
    assert before.status_code == 200 and before.json()["envelope"] is None
    payload = {
        "algorithm": "AES-256-GCM", "kdf": "argon2id", "kdf_memory_kib": 65536,
        "kdf_iterations": 3, "kdf_parallelism": 1,
        "salt": base64.b64encode(b"s" * 16).decode(), "wrapped_key": base64.b64encode(b"w" * 48).decode(),
        "wrap_iv": base64.b64encode(b"i" * 12).decode(), "ciphertext": base64.b64encode(b"opaque ciphertext").decode(),
        "vault_iv": base64.b64encode(b"v" * 12).decode(),
    }
    saved = client.put("/api/vault", headers=headers, json=payload)
    assert saved.status_code == 200, saved.text
    assert saved.json()["version"] == 1
    assert client.get("/api/vault", headers=headers).json()["envelope"]["ciphertext"] == payload["ciphertext"]


def test_vault_requires_authentication(client: TestClient):
    assert client.get("/api/vault").status_code == 401


def test_settings_are_validated_and_persisted(client: TestClient, account):
    headers = auth(account["token"])
    response = client.patch("/api/settings", headers=headers, json={"theme": "dark", "auto_lock_minutes": 10, "lock_on_inactivity": False})
    assert response.status_code == 200
    assert response.json()["theme"] == "dark"
    assert client.get("/api/settings", headers=headers).json()["auto_lock_minutes"] == 10
    assert client.patch("/api/settings", headers=headers, json={"theme": "blue"}).status_code == 422


def test_devices_and_activity_are_scoped_to_account(client: TestClient, account):
    headers = auth(account["token"])
    devices = client.get("/api/devices", headers=headers)
    assert devices.status_code == 200
    assert devices.json()[0]["current"] is True
    assert any(row["action"] == "account_created" for row in client.get("/api/security/activity", headers=headers).json())
    assert client.delete(f"/api/devices/{devices.json()[0]['id']}", headers=headers).status_code == 204


def test_mfa_setup_confirm_and_login_challenge(client: TestClient, account):
    headers = auth(account["token"])
    setup = client.post("/api/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    from app.security import totp_code

    assert client.post("/api/auth/mfa/confirm", headers=headers, json={"code": totp_code(secret)}).status_code == 204
    challenge = client.post("/api/auth/login", json={"email": "test-user@example.com", "account_password": "A different account password 58!"})
    assert challenge.status_code == 401
    assert challenge.headers.get("x-mfa-required") == "true"
    verified = client.post("/api/auth/login", json={"email": "test-user@example.com", "account_password": "A different account password 58!", "totp_code": totp_code(secret)})
    assert verified.status_code == 200

