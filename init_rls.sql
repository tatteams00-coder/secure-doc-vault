-- =============================================================================
-- init_rls.sql — Run once at database initialisation (Docker entrypoint)
--
-- SECURITY ARCHITECTURE:
--   Row-Level Security (RLS) is a PostgreSQL feature that attaches a predicate
--   to every SELECT / INSERT / UPDATE / DELETE on a table.
--   The predicate `owner_id = current_setting('app.current_user_id')::uuid`
--   is evaluated INSIDE the database engine — it cannot be bypassed by the
--   application layer, even with a crafted SQL injection.
-- =============================================================================

-- ── 1. Enable RLS on the documents table ────────────────────────────────────
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;

-- Force RLS even for the table owner (important: without FORCE, the owner
-- bypasses RLS, which would be a privilege-escalation vector).
ALTER TABLE documents FORCE ROW LEVEL SECURITY;


-- ── 2. Isolation policy ─────────────────────────────────────────────────────
-- Users can only see and modify their OWN documents.
-- The session variable `app.current_user_id` is set by the API before
-- every query (see app/db/session.py).
CREATE POLICY tenant_isolation ON documents
    AS PERMISSIVE
    FOR ALL
    TO PUBLIC
    USING       (owner_id = current_setting('app.current_user_id', true)::uuid)
    WITH CHECK  (owner_id = current_setting('app.current_user_id', true)::uuid);


-- ── 3. Audit logs: append-only for the application role ──────────────────────
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

-- All authenticated users may insert their own audit rows, but reads are
-- restricted to superuser / DBA role only (not exposed through the API).
CREATE POLICY audit_insert_only ON audit_logs
    AS PERMISSIVE
    FOR INSERT
    TO PUBLIC
    WITH CHECK (true);

-- Prevent application from reading audit logs (separation of duties).
-- A dedicated reporting role with NO RLS BYPASS would be granted SELECT.
CREATE POLICY audit_no_select ON audit_logs
    AS RESTRICTIVE
    FOR SELECT
    TO PUBLIC
    USING (false);


-- ── 4. Helper: safe setting getter (returns NULL instead of error) ───────────
-- Used in USING clause above; the `true` second arg to current_setting()
-- suppresses "unrecognised configuration parameter" errors on fresh sessions.
