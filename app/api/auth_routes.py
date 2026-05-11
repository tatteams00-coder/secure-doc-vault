"""
Auth Routes — /auth/register & /auth/login
============================================
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import AuditAction, write_audit_log
from app.core.auth import create_access_token
from app.core.config import get_settings
from app.core.security import hash_password, verify_password
from app.db.session import get_db
from app.models.models import User
from app.schemas.schemas import (
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])
settings = get_settings()

DbDep = Annotated[Session, Depends(get_db)]


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
)
def register(
    body: UserRegisterRequest,
    request: Request,
    db: DbDep,
) -> User:
    # Check for duplicate email (case-insensitive)
    existing = db.scalar(select(User).where(User.email == body.email.lower()))
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    user = User(
        email=body.email.lower(),
        hashed_password=hash_password(body.password),
        full_name=body.full_name,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    write_audit_log(
        db,
        action=AuditAction.REGISTER,
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )

    return user


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Obtain a JWT access token",
)
def login(
    body: UserLoginRequest,
    request: Request,
    db: DbDep,
) -> TokenResponse:
    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")

    user = db.scalar(select(User).where(User.email == body.email.lower()))

    # Use the same error message whether the user doesn't exist or the
    # password is wrong — prevents user enumeration attacks.
    if not user or not verify_password(body.password, user.hashed_password):
        write_audit_log(
            db,
            action=AuditAction.LOGIN_FAILED,
            status="FAILURE",
            user_id=user.id if user else None,
            ip_address=ip,
            user_agent=ua,
            detail={"email": body.email},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )

    token = create_access_token(user.id, user.email)

    write_audit_log(
        db,
        action=AuditAction.LOGIN_SUCCESS,
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=ip,
        user_agent=ua,
    )

    return TokenResponse(
        access_token=token,
        expires_in=settings.JWT_EXPIRE_MINUTES * 60,
    )
