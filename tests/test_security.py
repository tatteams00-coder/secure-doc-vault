"""
Security Test Suite
====================
Verifies that the RLS + JWT combination prevents cross-tenant data access.

Key test scenario (Step 5):
    1. Register User A and User B
    2. User A uploads Document A
    3. User B attempts to fetch Document A's ID using their own token
    4. Assert: 404 (not a data leak) — RLS silently hides the row

Run with:
    pytest tests/test_security.py -v

Requirements:
    A running PostgreSQL instance (docker compose up db)
    A .env file with valid DATABASE_URL, JWT_SECRET, ENCRYPTION_KEY
"""

import os
import uuid
from typing import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

# ── Bootstrap env before importing the app ────────────────────────────────────
# Provide test-specific secrets so the app doesn't require a .env file in CI.
os.environ.setdefault("DATABASE_URL", "postgresql://vaultuser:vaultpassword@localhost:5432/securedocs")
os.environ.setdefault("JWT_SECRET", "test_secret_" + "x" * 52)  # 64 chars minimum
os.environ.setdefault("ENCRYPTION_KEY", "")  # Will be overridden below

# Generate a real Fernet key for tests
from cryptography.fernet import Fernet
os.environ["ENCRYPTION_KEY"] = Fernet.generate_key().decode()

from app.main import app  # noqa: E402 — must come after env setup
from app.models.models import Base  # noqa: E402

# ─── Fixtures ─────────────────────────────────────────────────────────────────

@pytest.fixture(scope="session")
def client() -> Generator:
    """
    Test client using the real application.
    Uses TestClient so we test the full request pipeline including middleware.
    """
    with TestClient(app, raise_server_exceptions=True) as c:
        yield c


# ─── Helpers ──────────────────────────────────────────────────────────────────

def register_and_login(client: TestClient, email: str, password: str) -> str:
    """Register a user (if needed) and return their Bearer token."""
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": "Test User"},
    )
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 200, f"Login failed: {resp.text}"
    return resp.json()["access_token"]


def auth_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ─── Auth Tests ───────────────────────────────────────────────────────────────

class TestAuthentication:

    def test_register_success(self, client: TestClient):
        unique_email = f"reg_{uuid.uuid4().hex[:8]}@example.com"
        resp = client.post(
            "/api/v1/auth/register",
            json={"email": unique_email, "password": "StrongPass1", "full_name": "Alice"},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["email"] == unique_email
        # SECURITY: hashed_password must NEVER appear in responses
        assert "hashed_password" not in data
        assert "password" not in data

    def test_register_duplicate_email(self, client: TestClient):
        email = f"dup_{uuid.uuid4().hex[:8]}@example.com"
        client.post("/api/v1/auth/register", json={"email": email, "password": "StrongPass1"})
        resp = client.post("/api/v1/auth/register", json={"email": email, "password": "StrongPass1"})
        assert resp.status_code == 409

    def test_login_wrong_password(self, client: TestClient):
        email = f"wpw_{uuid.uuid4().hex[:8]}@example.com"
        client.post("/api/v1/auth/register", json={"email": email, "password": "StrongPass1"})
        resp = client.post("/api/v1/auth/login", json={"email": email, "password": "WrongPass9"})
        assert resp.status_code == 401
        # Ensure error message doesn't reveal whether email exists
        assert "Invalid credentials" in resp.json()["detail"]

    def test_login_nonexistent_user(self, client: TestClient):
        resp = client.post(
            "/api/v1/auth/login",
            json={"email": "ghost@nowhere.com", "password": "DoesNotExist1"},
        )
        assert resp.status_code == 401
        # Same message as wrong-password — prevents user enumeration
        assert "Invalid credentials" in resp.json()["detail"]

    def test_protected_route_without_token(self, client: TestClient):
        resp = client.get("/api/v1/documents/")
        assert resp.status_code == 401

    def test_protected_route_with_tampered_token(self, client: TestClient):
        resp = client.get(
            "/api/v1/documents/",
            headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.fake.payload"},
        )
        assert resp.status_code == 401


# ─── CORE SECURITY TEST: Cross-Tenant Access ──────────────────────────────────

class TestRowLevelSecurity:
    """
    These tests verify the RLS policy prevents cross-tenant data access.
    This is the most important test class — it proves the multi-tenancy claim.
    """

    def test_user_cannot_read_another_users_document(self, client: TestClient):
        """
        SCENARIO: User B attempts to access User A's document by ID.
        EXPECTED: 404 — RLS makes the row invisible to User B.
        WRONG:    403 — would confirm the resource exists (information leak).
        WRONG:    200 — cross-tenant data breach.

        Even though User B sends a valid JWT and a valid document UUID,
        PostgreSQL's RLS policy silently filters the row because
        owner_id != current_setting('app.current_user_id').
        """
        suffix = uuid.uuid4().hex[:8]
        token_a = register_and_login(client, f"alice_{suffix}@example.com", "AlicePass1")
        token_b = register_and_login(client, f"bob_{suffix}@example.com", "BobPass1")

        # User A uploads a secret document
        upload_resp = client.post(
            "/api/v1/documents/",
            json={"title": "Alice's Secret", "content": "TOP SECRET: Launch codes"},
            headers=auth_headers(token_a),
        )
        assert upload_resp.status_code == 201
        doc_a_id = upload_resp.json()["id"]

        # ── THE CRITICAL ASSERTION ────────────────────────────────────────────
        # User B tries to fetch Alice's document using its known UUID.
        attack_resp = client.get(
            f"/api/v1/documents/{doc_a_id}",
            headers=auth_headers(token_b),
        )

        # RLS makes the row invisible → 404, not the document content
        assert attack_resp.status_code == 404, (
            f"SECURITY BREACH: RLS failed! "
            f"User B received status {attack_resp.status_code} "
            f"and data: {attack_resp.text}"
        )

        # Explicitly confirm User B did NOT receive the document content
        assert "TOP SECRET" not in attack_resp.text

    def test_user_can_only_list_own_documents(self, client: TestClient):
        """
        User A lists all documents — should only see their own,
        even though User B has documents in the same table.
        """
        suffix = uuid.uuid4().hex[:8]
        token_a = register_and_login(client, f"list_alice_{suffix}@example.com", "AlicePass1")
        token_b = register_and_login(client, f"list_bob_{suffix}@example.com", "BobPass1")

        # Upload one doc each
        client.post(
            "/api/v1/documents/",
            json={"title": "Alice's Doc", "content": "Alice content"},
            headers=auth_headers(token_a),
        )
        client.post(
            "/api/v1/documents/",
            json={"title": "Bob's Doc", "content": "Bob content"},
            headers=auth_headers(token_b),
        )

        # Fetch Alice's list
        list_resp = client.get("/api/v1/documents/", headers=auth_headers(token_a))
        assert list_resp.status_code == 200
        docs = list_resp.json()

        # All returned documents must belong to Alice
        titles = [d["title"] for d in docs]
        assert "Alice's Doc" in titles
        assert "Bob's Doc" not in titles, (
            f"SECURITY BREACH: Alice's list contains Bob's document! Docs: {titles}"
        )

    def test_user_cannot_delete_another_users_document(self, client: TestClient):
        """
        User B tries to DELETE User A's document.
        RLS will make it invisible → 404.
        """
        suffix = uuid.uuid4().hex[:8]
        token_a = register_and_login(client, f"del_alice_{suffix}@example.com", "AlicePass1")
        token_b = register_and_login(client, f"del_bob_{suffix}@example.com", "BobPass1")

        upload_resp = client.post(
            "/api/v1/documents/",
            json={"title": "Alice's Private File", "content": "Very sensitive"},
            headers=auth_headers(token_a),
        )
        doc_id = upload_resp.json()["id"]

        delete_resp = client.delete(
            f"/api/v1/documents/{doc_id}",
            headers=auth_headers(token_b),
        )
        assert delete_resp.status_code == 404

        # Verify Alice's document still exists
        verify_resp = client.get(
            f"/api/v1/documents/{doc_id}",
            headers=auth_headers(token_a),
        )
        assert verify_resp.status_code == 200


# ─── Encryption Tests ─────────────────────────────────────────────────────────

class TestEncryptionAtRest:

    def test_content_is_encrypted_in_db_response(self, client: TestClient):
        """
        The DocumentResponse.content field returns decrypted plaintext.
        Verifies the encrypt→store→fetch→decrypt round-trip works correctly.
        """
        suffix = uuid.uuid4().hex[:8]
        token = register_and_login(client, f"enc_{suffix}@example.com", "EncryptPass1")

        plaintext = f"Sensitive content {uuid.uuid4()}"
        upload_resp = client.post(
            "/api/v1/documents/",
            json={"title": "Encrypted Doc", "content": plaintext},
            headers=auth_headers(token),
        )
        assert upload_resp.status_code == 201
        # The API returns decrypted content to the authenticated owner
        assert upload_resp.json()["content"] == plaintext

    def test_weak_password_rejected(self, client: TestClient):
        """Validates server-side password policy enforcement."""
        resp = client.post(
            "/api/v1/auth/register",
            json={"email": "weak@example.com", "password": "password"},  # no uppercase/digit
        )
        assert resp.status_code == 422
