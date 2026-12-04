from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    email: str
    password: str = Field(min_length=8)


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: UUID
    email: str
    kek_id: str


class IngestRequest(BaseModel):
    title: str
    content: str
    password: Optional[str] = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ClientChunkIn(BaseModel):
    chunk_index: int
    content_ciphertext_b64: str
    embedding_ciphertext_b64: str
    token_estimate: int = 0


class ClientIngestRequest(BaseModel):
    title: str
    document_ciphertext_b64: str
    wrapped_dek_b64: str
    wrapped_dek_kms_b64: str
    chunks: list[ClientChunkIn]
    metadata: dict[str, Any] = Field(default_factory=dict)


class DocumentOut(BaseModel):
    id: UUID
    title: str
    chunk_count: int
    created_at: datetime
    client_encrypted: bool = False


class ShareRequest(BaseModel):
    grantee_email: str
    password: Optional[str] = None
    can_share: bool = False


class QueryRequest(BaseModel):
    question: str
    password: Optional[str] = None
    top_k: Optional[int] = None
    document_ids: Optional[list[UUID]] = None


class QueryResponse(BaseModel):
    answer: str
    citations: list[dict[str, Any]]
    attestation: dict[str, Any]
    retrieval_count: int
    documents_searched: int
