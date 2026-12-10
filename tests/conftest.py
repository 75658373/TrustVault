"""Pytest fixtures providing isolated per-test databases, storage directories, and user clients."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@dataclass
class UserSession:
    client: TestClient
    user: dict


@pytest.fixture()
def vault_env(tmp_path: Path):
    settings = Settings(
        database_url=None,
        db_path=tmp_path / "trustvault_test.db",
        storage_dir=tmp_path / "blobs",
        session_ttl_hours=24,
        max_upload_bytes=2 * 1024 * 1024,
        secure_cookies=False,
        admin_email="admin@trustvault.test",
        admin_password="AdminPassword123!",
        admin_name="Vault Admin",
    )
    app = create_app(settings)

    def make_client() -> TestClient:
        return TestClient(app)

    def signup_and_login(email: str, password: str = "StrongPass123!", name: str = "User") -> UserSession:
        client = make_client()
        resp = client.post(
            "/api/auth/signup",
            json={"email": email, "password": password, "display_name": name},
        )
        assert resp.status_code == 201, resp.text
        return UserSession(client=client, user=resp.json()["user"])

    def login_existing(email: str, password: str) -> UserSession:
        client = make_client()
        resp = client.post(
            "/api/auth/login",
            json={"email": email, "password": password},
        )
        assert resp.status_code == 200, resp.text
        return UserSession(client=client, user=resp.json()["user"])

    return {
        "app": app,
        "settings": settings,
        "db": app.state.db,
        "make_client": make_client,
        "signup": signup_and_login,
        "login": login_existing,
    }
