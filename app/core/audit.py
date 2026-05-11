"""
Audit Logging
==============
A thin service that writes to the audit_logs table.

Design decisions:
  • audit_write() uses its OWN db session — it must not share the
    RLS-scoped session so that audit records are written even if the
    main transaction is rolled back (e.g. on a failed access attempt).
  • All writes are fire-and-forget from the route layer; audit failures
    are logged but never propagate to the client.
  • The audit_logs table has INSERT-only privileges for app_user — the
    application cannot delete or modify audit records.
"""

import logging
from typing import Optional
from uuid import UUID

from sqlalchemy.orm import Session

from app.models.models import AuditLog

logger = logging.getLogger(__name__)


# ─── Action constants ─────────────────────────────────────────────────────────
# Centralising action names prevents typos and makes searching logs easier.

class AuditAction:
    # Auth
    REGISTER        = "USER_REGISTER"
    LOGIN_SUCCESS   = "LOGIN_SUCCESS"
    LOGIN_FAILED    = "LOGIN_FAILED"

    # Documents
    DOC_UPLOAD      = "DOCUMENT_UPLOAD"
    DOC_LIST        = "DOCUMENT_LIST"
    DOC_READ        = "DOCUMENT_READ"
    DOC_DELETE      = "DOCUMENT_DELETE"

    # Security events
    UNAUTHORIZED    = "UNAUTHORIZED_ACCESS_ATTEMPT"
    TOKEN_INVALID   = "TOKEN_INVALID"


def write_audit_log(
    db: Session,
    *,
    action: str,
    status: str = "SUCCESS",
    user_id: Optional[UUID] = None,
    resource_type: Optional[str] = None,
    resource_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    detail: Optional[dict] = None,
) -> None:
    """
    Appends one record to audit_logs.

    Parameters
    ----------
    db            : A plain (non-RLS) session — must NOT be the RLS session.
    action        : Use AuditAction constants.
    status        : "SUCCESS" or "FAILURE"
    user_id       : UUID of the acting user (None for unauthenticated events).
    resource_type : e.g. "document", "user"
    resource_id   : UUID string of the affected resource.
    ip_address    : Request client IP (extracted from Request object in routes).
    user_agent    : HTTP User-Agent header.
    detail        : Arbitrary JSON for additional context.
    """
    try:
        log_entry = AuditLog(
            user_id=user_id,
            action=action,
            status=status,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id else None,
            ip_address=ip_address,
            user_agent=user_agent,
            detail=detail,
        )
        db.add(log_entry)
        db.commit()
    except Exception as exc:
        # Audit failure must NEVER break the main request flow.
        # Roll back the failed audit write only.
        db.rollback()
        logger.error("Failed to write audit log: %s | action=%s", exc, action)
