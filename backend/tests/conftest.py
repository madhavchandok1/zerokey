from __future__ import annotations

import os
from pathlib import Path
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@pytest.fixture(scope="session")
def client(tmp_path_factory: pytest.TempPathFactory):
    db_path = tmp_path_factory.mktemp("zerokey-db") / "test.sqlite3"
    os.environ["ZEROKEY_DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def account(client: TestClient):
    response = client.post("/api/auth/register", json={
        "full_name": "Test User",
        "email": "test-user@example.com",
        "account_password": "A different account password 58!",
        "device_name": "Test browser",
    })
    if response.status_code == 409:
        response = client.post("/api/auth/login", json={
            "email": "test-user@example.com",
            "account_password": "A different account password 58!",
            "device_name": "Test browser",
        })
    assert response.status_code in (200, 201), response.text
    result = response.json()
    return {"token": result["access_token"], "user": result["user"]}

