"""
Pydantic Schemas
=================
Request bodies and response models for all API endpoints.
Using separate In/Out schemas enforces the principle that we never
accidentally return sensitive fields (e.g. hashed_password) to the client.
"""

import uuid
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, EmailStr, Field, field_validator


# ─── Auth ─────────────────────────────────────────────────────────────────────

class UserRegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: Optional[str] = Field(default=None, max_length=200)

    @field_validator("password")
    @classmethod
    def password_strength(cls, v: str) -> str:
        """Enforce a minimal password policy server-side."""
        if not any(c.isupper() for c in v):
            raise ValueError("Password must contain at least one uppercase letter")
        if not any(c.isdigit() for c in v):
            raise ValueError("Password must contain at least one digit")
        return v


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds


class UserResponse(BaseModel):
    id: uuid.UUID
    email: str
    full_name: Optional[str]
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


# ─── Documents ────────────────────────────────────────────────────────────────

class DocumentUploadRequest(BaseModel):
    title: str = Field(min_length=1, max_length=500)
    content: str = Field(min_length=1, description="Plaintext content to encrypt and store")
    file_type: str = Field(default="text/plain", max_length=100)


class DocumentResponse(BaseModel):
    """
    Returned to the client — note: content is the DECRYPTED plaintext.
    content_encrypted is never exposed via the API.
    """
    id: uuid.UUID
    owner_id: uuid.UUID
    title: str
    content: str  # decrypted at the service layer before this model is populated
    file_type: str
    size_bytes: int
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class DocumentListResponse(BaseModel):
    """List view — omits content for performance."""
    id: uuid.UUID
    owner_id: uuid.UUID
    title: str
    file_type: str
    size_bytes: int
    created_at: datetime

    model_config = {"from_attributes": True}


# ─── Audit ────────────────────────────────────────────────────────────────────

class AuditLogResponse(BaseModel):
    id: int
    user_id: Optional[uuid.UUID]
    action: str
    resource_type: Optional[str]
    resource_id: Optional[str]
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}
