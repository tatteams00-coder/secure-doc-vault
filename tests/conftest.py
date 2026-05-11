"""
Pytest Configuration & Shared Fixtures
========================================
Provides a clean database state for each test session.
"""

import os
import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

# ── Set test environment variables BEFORE importing the app ───────────────────
os.environ["DATABASE_URL"] = os.getenv(
    "TEST_DATABASE_URL",
    "postgresql://vaultuser:vaultpassword@localhost:5432/securedocs"
)
os.environ["JWT_SECRET"] = "test_jwt_secret_" + "a" * 48
os.environ["ENCRYPTION_KEY"] = Fernet.generate_key().decode()
os.environ["APP_ENV"] = "test"
os.environ["APP_DEBUG"] = "false"

from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    """Session-scoped TestClient — one client for all tests."""
    with TestClient(app, raise_server_exceptions=True) as c:
        yield c


@pytest.fixture
def unique_email():
    """Returns a guaranteed-unique email address for each test."""
    return f"user_{uuid.uuid4().hex[:10]}@example.com"


@pytest.fixture
def registered_user(client: TestClient, unique_email: str):
    """Registers a user and returns (email, password, token)."""
    password = "TestPass1"
    client.post(
        "/api/v1/auth/register",
        json={"email": unique_email, "password": password, "full_name": "Test User"},
    )
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": unique_email, "password": password},
    )
    token = resp.json()["access_token"]
    return {"email": unique_email, "password": password, "token": token}
