from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import (
    create_access_token,
    get_current_user,
    register_user,
    verify_password,
)
from app.api.schemas import (
    ClientIngestRequest,
    DocumentOut,
    IngestRequest,
    LoginRequest,
    QueryRequest,
    QueryResponse,
    RegisterRequest,
    ShareRequest,
    TokenOut,
)
from app.db.models import Document, User
from app.db.session import get_db
from app.enclave import get_enclave
from app.enclave.attestation import issue_attestation
from app.ingestion.pipeline import ingest_client_encrypted, ingest_plaintext_for_user, share_document

router = APIRouter(prefix="/v1")


@router.post("/auth/register", response_model=TokenOut, status_code=201)
async def register(body: RegisterRequest, db: AsyncSession = Depends(get_db)):
    existing = await db.execute(select(User).where(User.email == body.email.lower().strip()))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Email already registered")
    try:
        user = await register_user(db, body.email, body.password)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    token = create_access_token(user.id, user.email)
    return TokenOut(
        access_token=token,
        user_id=user.id,
        email=user.email,
        kek_id=user.kek_id,
    )


@router.post("/auth/login", response_model=TokenOut)
async def login(body: LoginRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.email == body.email.lower().strip()))
    user = result.scalar_one_or_none()
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token(user.id, user.email)
    return TokenOut(
        access_token=token,
        user_id=user.id,
        email=user.email,
        kek_id=user.kek_id,
    )


@router.post("/documents", response_model=DocumentOut, status_code=201)
async def ingest(
    body: IngestRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    doc = await ingest_plaintext_for_user(
        db,
        user,
        title=body.title,
        plaintext=body.content,
        password=body.password,
        metadata=body.metadata,
    )
    return DocumentOut(
        id=doc.id,
        title=doc.title,
        chunk_count=len(doc.chunks),
        created_at=doc.created_at,
        client_encrypted=False,
    )


@router.post("/documents/client-encrypted", response_model=DocumentOut, status_code=201)
async def ingest_encrypted(
    body: ClientIngestRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    doc = await ingest_client_encrypted(
        db,
        user,
        title=body.title,
        document_ciphertext_b64=body.document_ciphertext_b64,
        wrapped_dek_b64=body.wrapped_dek_b64,
        wrapped_dek_kms_b64=body.wrapped_dek_kms_b64,
        chunks=[c.model_dump() for c in body.chunks],
        metadata=body.metadata,
    )
    return DocumentOut(
        id=doc.id,
        title=doc.title,
        chunk_count=len(doc.chunks),
        created_at=doc.created_at,
        client_encrypted=True,
    )


@router.get("/documents", response_model=list[DocumentOut])
async def list_docs(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Document)
        .options(selectinload(Document.chunks), selectinload(Document.grants))
        .where(Document.owner_id == user.id)
        .order_by(Document.created_at.desc())
    )
    # Also include granted docs
    from app.db.models import DocumentGrant

    granted = await db.execute(
        select(Document)
        .options(selectinload(Document.chunks))
        .join(DocumentGrant, DocumentGrant.document_id == Document.id)
        .where(DocumentGrant.user_id == user.id)
        .order_by(Document.created_at.desc())
    )
    seen: set[uuid.UUID] = set()
    out: list[DocumentOut] = []
    for doc in list(result.scalars().all()) + list(granted.scalars().unique().all()):
        if doc.id in seen:
            continue
        seen.add(doc.id)
        out.append(
            DocumentOut(
                id=doc.id,
                title=doc.title,
                chunk_count=len(doc.chunks),
                created_at=doc.created_at,
                client_encrypted=bool((doc.metadata_json or {}).get("client_encrypted")),
            )
        )
    return out


@router.post("/documents/{document_id}/share", status_code=201)
async def share(
    document_id: uuid.UUID,
    body: ShareRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(User).where(User.email == body.grantee_email.lower().strip()))
    grantee = result.scalar_one_or_none()
    if not grantee:
        raise HTTPException(status_code=404, detail="Grantee not found")
    try:
        grant = await share_document(
            db,
            user,
            document_id,
            grantee,
            password=body.password,
            can_share=body.can_share,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Share failed: {exc}") from exc
    return {
        "document_id": str(document_id),
        "grantee_id": str(grantee.id),
        "grantee_email": grantee.email,
        "grant_id": str(grant.id),
    }


@router.post("/query", response_model=QueryResponse)
async def query(
    body: QueryRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    enclave = get_enclave()
    result = await enclave.secure_query(
        db,
        user,
        body.question,
        password=body.password,
        top_k=body.top_k,
        document_ids=body.document_ids,
    )
    return QueryResponse(
        answer=result.answer,
        citations=result.citations,
        attestation=result.attestation,
        retrieval_count=result.retrieval_count,
        documents_searched=result.documents_searched,
    )


@router.get("/enclave/attestation")
async def attestation():
    return issue_attestation(nonce="healthcheck").to_dict()
