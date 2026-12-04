from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import (
    LargeBinary,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


def _uuid() -> uuid.UUID:
    return uuid.uuid4()


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(256), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    # Salt for client/server KEK derivation (not the password itself)
    kek_salt: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    # User KEK wrapped under KMS master (server can unwrap only with master — enclave path)
    wrapped_user_kek: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    kek_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    documents: Mapped[list[Document]] = relationship(back_populates="owner")
    grants: Mapped[list[DocumentGrant]] = relationship(back_populates="user")


class Document(Base):
    __tablename__ = "documents"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    # Opaque ciphertext of full document (client-side encrypted)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    content_nonce_aad: Mapped[str] = mapped_column(String(128), default="")
    # DEK wrapped under owner's user KEK
    wrapped_dek: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    dek_kek_id: Mapped[str] = mapped_column(String(128), nullable=False)
    # Optional: also wrap DEK under KMS master for enclave recovery
    wrapped_dek_kms: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    owner: Mapped[User] = relationship(back_populates="documents")
    chunks: Mapped[list[EncryptedChunk]] = relationship(back_populates="document", cascade="all, delete-orphan")
    grants: Mapped[list[DocumentGrant]] = relationship(back_populates="document", cascade="all, delete-orphan")


class EncryptedChunk(Base):
    __tablename__ = "encrypted_chunks"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    document_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    # AES-GCM ciphertext of chunk text
    content_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    # AES-GCM ciphertext of float32 embedding (searchable only after decrypt in enclave)
    embedding_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    token_estimate: Mapped[int] = mapped_column(Integer, default=0)

    document: Mapped[Document] = relationship(back_populates="chunks")


class DocumentGrant(Base):
    """Per-user access: DEK re-wrapped under the grantee's user KEK."""

    __tablename__ = "document_grants"
    __table_args__ = (UniqueConstraint("document_id", "user_id", name="uq_doc_user_grant"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    document_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    wrapped_dek: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    kek_id: Mapped[str] = mapped_column(String(128), nullable=False)
    can_query: Mapped[bool] = mapped_column(Boolean, default=True)
    can_share: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    document: Mapped[Document] = relationship(back_populates="grants")
    user: Mapped[User] = relationship(back_populates="grants")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), index=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    detail: Mapped[str] = mapped_column(Text, default="")
    enclave_mode: Mapped[str] = mapped_column(String(32), default="simulate")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
