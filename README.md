# 🔐 Secure Document Vault

> A production-grade portfolio project demonstrating **Shift-Left Security** — embedding security controls at every layer of the stack, from the database engine to the HTTP response headers.

**Stack:** Python · FastAPI · PostgreSQL 16 · SQLAlchemy · Docker · JWT · AES-256

---
## Architecture
┌─────────────────────────────────────────────────────────────┐
│  Client / Browser                                           │
└──────────────────────────┬──────────────────────────────────┘
│ HTTPS
┌──────────────────────────▼──────────────────────────────────┐
│  Layer 5 │ HTTP Security Headers                            │
│          │ HSTS · X-Frame-Options · nosniff · no-referrer   │
├──────────────────────────────────────────────────────────────┤
│  Layer 4 │ JWT Authentication                               │
│          │ HS256 signed · BCrypt passwords · short-lived    │
├──────────────────────────────────────────────────────────────┤
│  Layer 3 │ RLS Bridge Middleware                            │
│          │ set_config('app.current_user_id', jwt.sub)        │
├──────────────────────────────────────────────────────────────┤
│  Layer 2 │ PostgreSQL Row-Level Security                    │
│          │ USING (owner_id = current_setting(...)::uuid)    │
├──────────────────────────────────────────────────────────────┤
│  Layer 1 │ AES-256 Encryption at Rest                       │
│          │ Fernet ciphertext · plaintext never persisted    │
└──────────────────────────┬──────────────────────────────────┘
│
┌────────▼────────┐
│  PostgreSQL 16  │
│  + audit_logs   │
└─────────────────┘

## Table of Contents

1. [Security Architecture](#security-architecture)
2. [Project Structure](#project-structure)
3. [Quick Start (Local)](#quick-start-local)
4. [API Reference](#api-reference)
5. [Running Tests](#running-tests)
6. [Deployment](#deployment)
7. [Environment Variables](#environment-variables)

---

## Security Architecture

## Security Audit

| Control | Implementation | Threat mitigated |
|---------|---------------|-----------------|
| **AES-256 encryption** | `cryptography.Fernet` — content encrypted before every INSERT, decrypted after SELECT. Key loaded from `ENCRYPTION_KEY` env var only. | Database breach / SQL injection exfiltration |
| **PostgreSQL RLS** | `FORCE ROW LEVEL SECURITY` + `USING (owner_id = current_setting('app.current_user_id')::uuid)`. Even `SELECT *` with no WHERE clause returns only the authenticated user's rows. | Insecure Direct Object Reference (IDOR) |
| **JWT (HS256)** | Stateless tokens signed with `JWT_SECRET`. Hard expiry via `exp` claim. All invalid-token cases return identical `401` to prevent error-based enumeration. | Session hijacking, credential brute-force |
| **BCrypt (rounds=12)** | Passwords hashed with work factor 12 (~300ms per hash). Plaintext is never stored or logged. | Credential stuffing, leaked hash cracking |
| **RLS bridge middleware** | `get_rls_db()` calls `set_config('app.current_user_id', user_id, false)` before every document query, cleared on session return. | Pool contamination, missing WHERE clause bugs |
| **Append-only audit log** | `audit_logs` table has INSERT-only privileges for the app role. Every auth event, document action, and failed access attempt is recorded with IP and user-agent. | Forensic blind spots, log tampering |
| **Least-privilege DB role** | App connects as `vaultuser`, not `postgres`. Grants scoped per table: SELECT+INSERT on users, full CRUD on documents (gated by RLS), INSERT-only on audit_logs. | Privilege escalation via DB connection |
| **HTTP security headers** | HSTS, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer applied to every response via middleware. | Clickjacking, MIME sniffing, referrer leakage |

### Verified by automated tests

```
✅ TestRowLevelSecurity::test_user_cannot_read_another_users_document
✅ TestRowLevelSecurity::test_user_can_only_list_own_documents
✅ TestRowLevelSecurity::test_user_cannot_delete_another_users_document
✅ TestEncryptionAtRest::test_content_is_encrypted_in_db_response
✅ TestAuthentication::test_login_nonexistent_user  (same error as wrong password — no enumeration)
```

### Layer 1 — AES-256 Encryption at Rest

**File:** `app/core/security.py`

Document content is encrypted with the `cryptography` library's **Fernet** scheme (AES-128-CBC + HMAC-SHA256 with a 256-bit key) before being written to the database. The database column `documents.content_encrypted` contains only ciphertext.

```
plaintext ──encrypt_content()──► ciphertext ──INSERT──► PostgreSQL
PostgreSQL ──SELECT──► ciphertext ──decrypt_content()──► plaintext
```

**Threat mitigated:** Database breach / SQL injection data exfiltration. Even with direct database access, an attacker sees only random bytes.

**Key management:**
- The `ENCRYPTION_KEY` is a Fernet key loaded exclusively from environment variables.
- It is never logged, committed to VCS, or included in Docker images.
- Key rotation requires re-encrypting rows (a migration script should be written per key rotation policy).

### Layer 2 — PostgreSQL Row-Level Security (RLS)

**File:** `scripts/init_rls.sql`

PostgreSQL enforces data isolation at the storage engine level using a **tenant isolation policy**:

```sql
CREATE POLICY tenant_isolation ON documents
    FOR ALL TO app_user
    USING (
        owner_id = current_setting('app.current_user_id', true)::uuid
    )
    WITH CHECK (
        owner_id = current_setting('app.current_user_id', true)::uuid
    );
```

`FORCE ROW LEVEL SECURITY` is also set, meaning the policy applies even to the table owner — preventing privilege escalation via SQLAlchemy.

**Threat mitigated:** Insecure Direct Object Reference (IDOR). Even if a developer forgets to add a `WHERE owner_id = ?` clause, PostgreSQL silently returns 0 rows for cross-tenant queries.

### Layer 3 — RLS Bridge Middleware

**File:** `app/api/document_routes.py` → `get_rls_session()`

Before any document query executes, a FastAPI dependency sets the PostgreSQL session variable that the RLS policy reads:

```python
db.execute(
    text("SELECT set_config('app.current_user_id', :uid, true)"),
    {"uid": str(current_user.user_id)},
)
```

The `true` flag scopes the variable to the **current transaction** only. The variable is also explicitly cleared on session return, preventing cross-request contamination in the connection pool.

### Layer 4 — Stateless JWT Authentication

**File:** `app/core/auth.py`

- Tokens are signed with **HS256** using a secret loaded from `JWT_SECRET`.
- Tokens expire after `JWT_EXPIRE_MINUTES` (default: 60 minutes).
- The `sub` claim carries the user's UUID, which becomes the RLS context.
- All invalid-token scenarios return the same `401` response to prevent error-based user enumeration.
- Passwords are hashed with **BCrypt** (work factor 12) — never stored or logged in plaintext.

### Layer 5 — HTTP Security Headers

**File:** `app/main.py` → `security_headers_middleware`

Every response includes:

| Header | Value | Purpose |
|--------|-------|---------|
| `Strict-Transport-Security` | `max-age=63072000` | Forces HTTPS for 2 years |
| `X-Content-Type-Options` | `nosniff` | Prevents MIME sniffing attacks |
| `X-Frame-Options` | `DENY` | Prevents clickjacking |
| `Referrer-Policy` | `no-referrer` | No URL leakage in referrer headers |

### Audit Logging

**File:** `app/core/audit.py`

Every significant action (login, failed login, document upload, cross-tenant access attempt) is written to `audit_logs` using a **separate database session** from the main request. This ensures:

1. Audit records are written even when the main transaction is rolled back (e.g. on failed authentication).
2. The app_user role has **INSERT-only** privileges on `audit_logs` — records cannot be deleted or modified.

---

## Project Structure

```
secure-doc-vault/
├── app/
│   ├── api/
│   │   ├── auth_routes.py       # POST /auth/register, /auth/login
│   │   └── document_routes.py   # CRUD /documents — RLS bridge lives here
│   ├── core/
│   │   ├── audit.py             # Append-only audit log writer
│   │   ├── auth.py              # JWT creation & FastAPI dependency
│   │   ├── config.py            # Pydantic-settings env var loader
│   │   └── security.py          # AES-256 encryption + BCrypt hashing
│   ├── db/
│   │   └── session.py           # Engine, SessionLocal, get_rls_db()
│   ├── models/
│   │   └── models.py            # SQLAlchemy ORM: User, Document, AuditLog
│   ├── schemas/
│   │   └── schemas.py           # Pydantic request/response models
│   └── main.py                  # FastAPI app, middleware, router wiring
├── scripts/
│   └── init_rls.sql             # DDL: tables, RLS policy, grants
├── tests/
│   ├── conftest.py              # Pytest fixtures, test env setup
│   └── test_security.py         # Cross-tenant RLS + auth security tests
├── .env.example                 # Secret template (commit this, not .env)
├── .dockerignore
├── .gitignore
├── docker-compose.yml           # Local dev: PostgreSQL 16 + API
├── Dockerfile                   # Multi-stage production build
├── pytest.ini
├── requirements.txt
└── README.md
```

---

## How to Run

### Option A — Docker (recommended)

Requires Docker Desktop.

```bash
git clone https://github.com/YOUR_USERNAME/secure-doc-vault.git
cd secure-doc-vault

# 1. Copy and fill in secrets
cp .env.example .env
# Generate JWT_SECRET:
python -c "import secrets; print('JWT_SECRET=' + secrets.token_hex(64))"
# Generate ENCRYPTION_KEY:
python -c "from cryptography.fernet import Fernet; print('ENCRYPTION_KEY=' + Fernet.generate_key().decode())"

# 2. Start everything (PostgreSQL + API)
docker compose up --build
```

The API will be live at **http://localhost:8000/docs**

### Option B — Local Python + PostgreSQL

For machines where Docker is unavailable (e.g. Windows Home).

```bash
# 1. Install PostgreSQL 16 from postgresql.org, then:
psql -U postgres -d securedocs -f scripts/init_rls.sql

# 2. Create virtual environment with Python 3.12
python -m venv .venv
.venv\Scripts\activate        # Windows
source .venv/bin/activate     # Mac/Linux

# 3. Install dependencies
pip install -r requirements.txt

# 4. Copy and fill in .env (same as above)
cp .env.example .env

# 5. Start the API
python -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Run the security tests

```bash
pytest tests/test_security.py -v
```

Expected output: **11 passed** — including the critical RLS cross-tenant access tests.

### Stop everything (Docker)

```bash
docker compose down        # stop containers
docker compose down -v     # also delete the database volume
```
---

## API Reference

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/api/v1/auth/register` | ❌ | Create account |
| `POST` | `/api/v1/auth/login` | ❌ | Obtain JWT |
| `GET`  | `/api/v1/documents/` | ✅ | List own documents |
| `POST` | `/api/v1/documents/` | ✅ | Upload & encrypt document |
| `GET`  | `/api/v1/documents/{id}` | ✅ | Fetch & decrypt document |
| `DELETE` | `/api/v1/documents/{id}` | ✅ | Delete document |
| `GET`  | `/health` | ❌ | Health check |

---

## Running Tests

```bash
# Install dependencies
pip install -r requirements.txt

# Ensure PostgreSQL is running (starts the db container only)
docker compose up db -d

# Run the full security test suite
pytest tests/test_security.py -v

# Run with coverage
pytest tests/ -v --cov=app --cov-report=term-missing
```

### Key Security Test

`TestRowLevelSecurity::test_user_cannot_read_another_users_document` is the most important test. It:

1. Registers User A and User B
2. User A uploads a document
3. User B sends a valid JWT + correct document UUID
4. Asserts the response is `404` (RLS hides the row)

---

## Deployment

### Render

1. Create a new **Web Service** pointing to this repository.
2. Set **Build Command:** `pip install -r requirements.txt`
3. Set **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
4. Add a **PostgreSQL** add-on and copy the connection string to `DATABASE_URL`.
5. Set all environment variables from `.env.example` in the Render dashboard.

### Railway

```bash
railway login
railway init
railway add --plugin postgresql
railway up
```

Set environment variables via `railway variables set KEY=VALUE`.

---

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `DATABASE_URL` | ✅ | PostgreSQL connection string |
| `JWT_SECRET` | ✅ | ≥64 random hex characters |
| `JWT_ALGORITHM` | — | Default: `HS256` |
| `JWT_EXPIRE_MINUTES` | — | Default: `60` |
| `ENCRYPTION_KEY` | ✅ | Fernet key (generate with `Fernet.generate_key()`) |
| `APP_ENV` | — | `development` or `production` |
| `APP_DEBUG` | — | `true` enables SQL echo and Swagger UI |

> ⚠️ **Never commit `.env` to version control.** Only `.env.example` (with placeholder values) should be committed.
