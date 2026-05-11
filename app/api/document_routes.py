"""
Document Routes — /documents
==============================
All routes require a valid JWT.  The RLS dependency sets the PostgreSQL
session variable `app.current_user_id` before any query runs so that the
database-level policy filters rows automatically.

RLS Flow per request:
  1. Bearer token validated → user_id extracted (auth.py)
  2. get_rls_db(user_id) called → PostgreSQL SET LOCAL app.current_user_id = <uuid>
  3. SQLAlchemy query runs → PostgreSQL RLS policy filters rows silently
  4. Session closed → variable cleared

Even a `SELECT * FROM documents` with no WHERE clause will only return
the authenticated user's rows — enforced by the database engine itself.
"""

from typing import Annotated, Generator

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import AuditAction, write_audit_log
from app.core.auth import CurrentUser
from app.core.security import decrypt_content, encrypt_content
from app.db.session import SessionLocal, get_db, get_rls_db
from app.models.models import Document
from app.schemas.schemas import (
    DocumentListResponse,
    DocumentResponse,
    DocumentUploadRequest,
)

router = APIRouter(prefix="/documents", tags=["Documents"])

# Type aliases
DbDep = Annotated[Session, Depends(get_db)]


def get_rls_session(current_user: CurrentUser) -> Generator[Session, None, None]:
    """
    FastAPI dependency that yields a PostgreSQL session with RLS context set.
    The user_id comes from the validated JWT (current_user.user_id).

    SECURITY CRITICAL: This is the bridge between the JWT layer and the
    database-level RLS enforcement. Without this, RLS would reject all
    queries because app.current_user_id would be unset.
    """
    yield from get_rls_db(current_user.user_id)


RlsDbDep = Annotated[Session, Depends(get_rls_session)]


# ─── Upload Document ──────────────────────────────────────────────────────────
@router.post(
    "/",
    response_model=DocumentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and encrypt a new document",
)
def upload_document(
    body: DocumentUploadRequest,
    request: Request,
    current_user: CurrentUser,
    rls_db: RlsDbDep,
    audit_db: DbDep,
) -> DocumentResponse:
    ciphertext = encrypt_content(body.content)

    doc = Document(
        owner_id=current_user.user_id,
        title=body.title,
        content_encrypted=ciphertext,
        file_type=body.file_type,
        size_bytes=len(body.content.encode("utf-8")),
    )
    rls_db.add(doc)
    rls_db.flush()  # Sends INSERT, gets DB-generated values, stays in transaction

    # Capture all values NOW while still in transaction and RLS context is active
    doc_id = doc.id
    doc_owner_id = doc.owner_id
    doc_title = doc.title
    doc_file_type = doc.file_type
    doc_size_bytes = doc.size_bytes
    doc_created_at = doc.created_at
    doc_updated_at = doc.updated_at
    doc_ciphertext = doc.content_encrypted

    rls_db.commit()  # Commit after capturing all values

    write_audit_log(
        audit_db,
        action=AuditAction.DOC_UPLOAD,
        user_id=current_user.user_id,
        resource_type="document",
        resource_id=str(doc_id),
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )

    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)

    return DocumentResponse(
        id=doc_id,
        owner_id=doc_owner_id,
        title=doc_title,
        content=decrypt_content(doc_ciphertext),
        file_type=doc_file_type,
        size_bytes=doc_size_bytes,
        created_at=doc_created_at if doc_created_at else now,
        updated_at=doc_updated_at if doc_updated_at else now,
    )
    # Encrypt BEFORE touching the database
    ciphertext = encrypt_content(body.content)

    doc = Document(
        owner_id=current_user.user_id,
        title=body.title,
        content_encrypted=ciphertext,
        file_type=body.file_type,
        size_bytes=len(body.content.encode("utf-8")),
    )
    rls_db.add(doc)
    rls_db.commit()
    rls_db.add(doc)
    rls_db.commit()

    # Build response directly from known values
    # (no refresh needed — created_at/updated_at come from DB defaults)
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)

    return DocumentResponse(
        id=doc.id,
        owner_id=doc.owner_id,
        title=doc.title,
        content=decrypt_content(doc.content_encrypted),
        file_type=doc.file_type,
        size_bytes=doc.size_bytes,
        created_at=doc.created_at if doc.created_at else now,
        updated_at=doc.updated_at if doc.updated_at else now,
    )

    write_audit_log(
        audit_db,
        action=AuditAction.DOC_UPLOAD,
        user_id=current_user.user_id,
        resource_type="document",
        resource_id=str(doc.id),
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )

    # Build response — decrypt so the caller gets their content back
    return DocumentResponse(
        id=doc.id,
        owner_id=doc.owner_id,
        title=doc.title,
        content=decrypt_content(doc.content_encrypted),
        file_type=doc.file_type,
        size_bytes=doc.size_bytes,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


# ─── List Documents ───────────────────────────────────────────────────────────

@router.get(
    "/",
    response_model=list[DocumentListResponse],
    summary="List all documents owned by the current user",
)
def list_documents(
    request: Request,
    current_user: CurrentUser,
    rls_db: RlsDbDep,
    audit_db: DbDep,
) -> list[Document]:
    """
    Returns document metadata (no content) for the authenticated user.
    PostgreSQL RLS silently filters to owner_id = current_user_id.
    """
    docs = rls_db.scalars(select(Document)).all()

    write_audit_log(
        audit_db,
        action=AuditAction.DOC_LIST,
        user_id=current_user.user_id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        detail={"count": len(docs)},
    )

    return docs  # type: ignore[return-value]


# ─── Get Single Document ──────────────────────────────────────────────────────

@router.get(
    "/{document_id}",
    response_model=DocumentResponse,
    summary="Retrieve and decrypt a single document",
)
def get_document(
    document_id: str,
    request: Request,
    current_user: CurrentUser,
    rls_db: RlsDbDep,
    audit_db: DbDep,
) -> DocumentResponse:
    """
    Fetches one document by ID.

    SECURITY: Even if an attacker supplies another user's document UUID,
    the RLS policy will make PostgreSQL return 0 rows for that query,
    resulting in a 404 — not a 403.  This avoids confirming that the
    resource exists (prevents resource enumeration).
    """
    doc = rls_db.scalar(
        select(Document).where(Document.id == document_id)
    )

    if doc is None:
        # Log the attempt before raising
        write_audit_log(
            audit_db,
            action=AuditAction.UNAUTHORIZED,
            status="FAILURE",
            user_id=current_user.user_id,
            resource_type="document",
            resource_id=document_id,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            detail={"reason": "document not found or RLS blocked access"},
        )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")

    write_audit_log(
        audit_db,
        action=AuditAction.DOC_READ,
        user_id=current_user.user_id,
        resource_type="document",
        resource_id=str(doc.id),
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )

    return DocumentResponse(
        id=doc.id,
        owner_id=doc.owner_id,
        title=doc.title,
        content=decrypt_content(doc.content_encrypted),
        file_type=doc.file_type,
        size_bytes=doc.size_bytes,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


# ─── Delete Document ──────────────────────────────────────────────────────────

@router.delete(
    "/{document_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a document",
)
def delete_document(
    document_id: str,
    request: Request,
    current_user: CurrentUser,
    rls_db: RlsDbDep,
    audit_db: DbDep,
) -> None:
    doc = rls_db.scalar(
        select(Document).where(Document.id == document_id)
    )
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")

    rls_db.delete(doc)
    rls_db.commit()

    write_audit_log(
        audit_db,
        action=AuditAction.DOC_DELETE,
        user_id=current_user.user_id,
        resource_type="document",
        resource_id=document_id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
