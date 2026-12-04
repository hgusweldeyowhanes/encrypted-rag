from __future__ import annotations

import uuid
from typing import Any, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import session_user_kek_from_token_password
from app.crypto.aes_gcm import encrypt, generate_dek
from app.crypto.embeddings_crypto import encrypt_embedding
from app.crypto.envelope import wrap_dek
from app.db.models import Document, DocumentGrant, EncryptedChunk, User
from app.embeddings import embed_one
from app.ingestion.chunking import chunk_text
from app.kms import get_kms


async def ingest_plaintext_for_user(
    db: AsyncSession,
    user: User,
    *,
    title: str,
    plaintext: str,
    password: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
) -> Document:
    """Server-assisted ingest that still encrypts before persistence.

    Mirrors the client SDK path: plaintext exists only ephemerally in the
    enclave/API process for this request — never stored.
    """
    user_kek = session_user_kek_from_token_password(user, password)
    kms = get_kms()
    dek = generate_dek()
    doc_id = uuid.uuid4()
    aad = str(doc_id).encode()

    doc_cipher = encrypt(plaintext.encode("utf-8"), dek, aad=aad)
    wrapped_for_user = wrap_dek(dek, user_kek, user.kek_id, aad=aad)
    wrapped_for_kms = kms.wrap(dek, "master", aad=aad)

    chunks = chunk_text(plaintext)
    enc_chunks: list[EncryptedChunk] = []
    for ch in chunks:
        content_ct = encrypt(ch.text.encode("utf-8"), dek, aad=aad).to_bytes()
        emb = embed_one(ch.text)
        emb_ct = encrypt_embedding(emb, dek, aad=aad)
        enc_chunks.append(
            EncryptedChunk(
                id=uuid.uuid4(),
                document_id=doc_id,
                chunk_index=ch.index,
                content_ciphertext=content_ct,
                embedding_ciphertext=emb_ct,
                token_estimate=max(1, len(ch.text.split())),
            )
        )

    doc = Document(
        id=doc_id,
        owner_id=user.id,
        title=title,
        ciphertext=doc_cipher.to_bytes(),
        wrapped_dek=wrapped_for_user.wrapped_dek,
        dek_kek_id=user.kek_id,
        wrapped_dek_kms=wrapped_for_kms,
        metadata_json=metadata or {},
        chunks=enc_chunks,
    )
    db.add(doc)
    db.add(
        DocumentGrant(
            id=uuid.uuid4(),
            document_id=doc_id,
            user_id=user.id,
            wrapped_dek=wrapped_for_user.wrapped_dek,
            kek_id=user.kek_id,
            can_query=True,
            can_share=True,
        )
    )
    await db.commit()
    await db.refresh(doc)
    return doc


async def ingest_client_encrypted(
    db: AsyncSession,
    user: User,
    *,
    title: str,
    document_ciphertext_b64: str,
    wrapped_dek_b64: str,
    wrapped_dek_kms_b64: str,
    chunks: list[dict[str, Any]],
    metadata: Optional[dict[str, Any]] = None,
) -> Document:
    """Pure client-side encrypted upload — server never sees plaintext or DEK."""
    import base64

    doc_id = uuid.uuid4()
    enc_chunks = [
        EncryptedChunk(
            id=uuid.uuid4(),
            document_id=doc_id,
            chunk_index=int(c["chunk_index"]),
            content_ciphertext=base64.b64decode(c["content_ciphertext_b64"]),
            embedding_ciphertext=base64.b64decode(c["embedding_ciphertext_b64"]),
            token_estimate=int(c.get("token_estimate", 0)),
        )
        for c in chunks
    ]
    wrapped_dek = base64.b64decode(wrapped_dek_b64)
    doc = Document(
        id=doc_id,
        owner_id=user.id,
        title=title,
        ciphertext=base64.b64decode(document_ciphertext_b64),
        wrapped_dek=wrapped_dek,
        dek_kek_id=user.kek_id,
        wrapped_dek_kms=base64.b64decode(wrapped_dek_kms_b64),
        metadata_json=metadata or {"client_encrypted": True},
        chunks=enc_chunks,
    )
    db.add(doc)
    db.add(
        DocumentGrant(
            id=uuid.uuid4(),
            document_id=doc_id,
            user_id=user.id,
            wrapped_dek=wrapped_dek,
            kek_id=user.kek_id,
            can_query=True,
            can_share=True,
        )
    )
    await db.commit()
    await db.refresh(doc)
    return doc


async def share_document(
    db: AsyncSession,
    owner: User,
    document_id: uuid.UUID,
    grantee: User,
    *,
    password: Optional[str] = None,
    can_share: bool = False,
) -> DocumentGrant:
    from sqlalchemy import select
    from sqlalchemy.orm import selectinload

    from app.crypto.envelope import unwrap_dek, wrap_dek, EnvelopeBlob

    result = await db.execute(
        select(Document).options(selectinload(Document.grants)).where(Document.id == document_id)
    )
    doc = result.scalar_one_or_none()
    if not doc or doc.owner_id != owner.id:
        raise PermissionError("Not document owner")

    owner_kek = session_user_kek_from_token_password(owner, password)
    aad = str(doc.id).encode()
    dek = unwrap_dek(
        EnvelopeBlob(wrapped_dek=doc.wrapped_dek, kek_id=doc.dek_kek_id),
        owner_kek,
        aad=aad,
    )
    grantee_kek = session_user_kek_from_token_password(grantee, None)
    wrapped = wrap_dek(dek, grantee_kek, grantee.kek_id, aad=aad)

    existing = await db.execute(
        select(DocumentGrant).where(
            DocumentGrant.document_id == document_id, DocumentGrant.user_id == grantee.id
        )
    )
    grant = existing.scalar_one_or_none()
    if grant:
        grant.wrapped_dek = wrapped.wrapped_dek
        grant.kek_id = grantee.kek_id
        grant.can_share = can_share
    else:
        grant = DocumentGrant(
            id=uuid.uuid4(),
            document_id=document_id,
            user_id=grantee.id,
            wrapped_dek=wrapped.wrapped_dek,
            kek_id=grantee.kek_id,
            can_query=True,
            can_share=can_share,
        )
        db.add(grant)
    await db.commit()
    await db.refresh(grant)
    return grant
