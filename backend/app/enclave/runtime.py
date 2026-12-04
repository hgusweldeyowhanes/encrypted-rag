from __future__ import annotations

import logging
import math
import uuid
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Optional

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth import session_user_kek_from_token_password
from app.config import get_settings
from app.crypto.aes_gcm import CipherPayload, decrypt
from app.crypto.embeddings_crypto import decrypt_embedding
from app.crypto.envelope import EnvelopeBlob, unwrap_dek
from app.db.models import AuditLog, DocumentGrant, EncryptedChunk, User
from app.embeddings import embed_one
from app.enclave.attestation import issue_attestation
from app.kms import get_kms

logger = logging.getLogger("enclave")


@dataclass
class RetrievedChunk:
    chunk_id: uuid.UUID
    document_id: uuid.UUID
    document_title: str
    text: str
    score: float


@dataclass
class EnclaveAnswer:
    answer: str
    citations: list[dict[str, Any]]
    attestation: dict[str, Any]
    retrieval_count: int
    documents_searched: int


class EnclaveRuntime:
    """Confidential processing boundary (Nitro/SGX simulation).

    Inside this boundary we may unwrap DEKs and hold plaintext briefly.
    Outside: only ciphertext, wrapped keys, and answers (optionally re-encrypted).
    """

    def __init__(self) -> None:
        self.settings = get_settings()
        self.kms = get_kms()

    async def secure_query(
        self,
        db: AsyncSession,
        user: User,
        question: str,
        *,
        password: Optional[str] = None,
        top_k: Optional[int] = None,
        document_ids: Optional[list[uuid.UUID]] = None,
    ) -> EnclaveAnswer:
        attestation = issue_attestation(nonce=str(uuid.uuid4()))
        top_k = top_k or self.settings.retrieval_top_k
        user_kek = session_user_kek_from_token_password(user, password)

        grants = await self._load_grants(db, user.id, document_ids)
        if not grants:
            await self._audit(db, user.id, "query_denied", "no grants")
            return EnclaveAnswer(
                answer="No accessible encrypted documents for this user.",
                citations=[],
                attestation=attestation.to_dict(),
                retrieval_count=0,
                documents_searched=0,
            )

        # Decrypt authorized embeddings ONLY inside the enclave
        query_vec = embed_one(question)
        scored: list[tuple[float, EncryptedChunk, DocumentGrant, bytes]] = []

        for grant in grants:
            aad = str(grant.document_id).encode()
            try:
                dek = unwrap_dek(
                    EnvelopeBlob(wrapped_dek=grant.wrapped_dek, kek_id=grant.kek_id),
                    user_kek,
                    aad=aad,
                )
            except Exception:
                # Fallback: KMS-wrapped DEK on the document (enclave recovery path)
                dek = self.kms.unwrap(
                    grant.document.wrapped_dek_kms,
                    "master",
                    aad=aad,
                )

            for chunk in grant.document.chunks:
                try:
                    emb = decrypt_embedding(chunk.embedding_ciphertext, dek, aad=aad)
                    score = _cosine(query_vec, emb)
                    scored.append((score, chunk, grant, dek))
                except Exception as exc:
                    logger.warning("Skip chunk %s: %s", chunk.id, exc)

        scored.sort(key=lambda x: x[0], reverse=True)
        top = scored[:top_k]

        plaintext_chunks: list[RetrievedChunk] = []
        for score, chunk, grant, dek in top:
            aad = str(grant.document_id).encode()
            text = decrypt(
                CipherPayload.from_bytes(chunk.content_ciphertext),
                dek,
                aad=aad,
            ).decode("utf-8")
            plaintext_chunks.append(
                RetrievedChunk(
                    chunk_id=chunk.id,
                    document_id=grant.document_id,
                    document_title=grant.document.title,
                    text=text,
                    score=score,
                )
            )

        answer = await self._llm_answer(question, plaintext_chunks)
        # Plaintext leaves scope here — do not log chunk bodies
        await self._audit(
            db,
            user.id,
            "enclave_query",
            f"docs={len(grants)} hits={len(plaintext_chunks)} mode={attestation.mode}",
        )

        citations = [
            {
                "chunk_id": str(c.chunk_id),
                "document_id": str(c.document_id),
                "document_title": c.document_title,
                "score": round(c.score, 4),
                "snippet": c.text[:240] + ("..." if len(c.text) > 240 else ""),
            }
            for c in plaintext_chunks
        ]
        return EnclaveAnswer(
            answer=answer,
            citations=citations,
            attestation=attestation.to_dict(),
            retrieval_count=len(plaintext_chunks),
            documents_searched=len(grants),
        )

    async def _load_grants(
        self,
        db: AsyncSession,
        user_id: uuid.UUID,
        document_ids: Optional[list[uuid.UUID]],
    ) -> list[DocumentGrant]:
        from app.db.models import Document

        stmt = (
            select(DocumentGrant)
            .options(selectinload(DocumentGrant.document).selectinload(Document.chunks))
            .where(DocumentGrant.user_id == user_id, DocumentGrant.can_query.is_(True))
        )
        if document_ids:
            stmt = stmt.where(DocumentGrant.document_id.in_(document_ids))
        result = await db.execute(stmt)
        return list(result.scalars().unique().all())

    async def _llm_answer(self, question: str, chunks: list[RetrievedChunk]) -> str:
        if not chunks:
            return "Insufficient decrypted context to answer."

        context = "\n\n".join(
            f"[{i}] ({c.document_title}) {c.text}" for i, c in enumerate(chunks, start=1)
        )
        if self.settings.llm_provider == "ollama":
            try:
                return await self._ollama(question, context)
            except Exception as exc:
                logger.warning("Ollama failed (%s); using stub", exc)

        # Stub local answer — grounded extractive, runs "inside" enclave
        lines = [
            f"[enclave:{self.settings.enclave_mode}] Grounded answer for: {question}",
            "",
        ]
        for i, c in enumerate(chunks[:3], start=1):
            snippet = c.text.replace("\n", " ")
            if len(snippet) > 280:
                snippet = snippet[:277] + "..."
            lines.append(f"[{i}] {snippet}")
        lines.append("")
        lines.append(
            "Plaintext existed only inside the confidential boundary; "
            "stored vectors/chunks remain encrypted at rest."
        )
        return "\n".join(lines)

    async def _ollama(self, question: str, context: str) -> str:
        system = (
            "You are a private RAG assistant running inside a confidential enclave. "
            "Answer ONLY from the provided decrypted sources. Cite [n]."
        )
        async with httpx.AsyncClient(timeout=120.0) as client:
            resp = await client.post(
                f"{self.settings.ollama_url.rstrip('/')}/api/chat",
                json={
                    "model": self.settings.ollama_model,
                    "stream": False,
                    "messages": [
                        {"role": "system", "content": system},
                        {
                            "role": "user",
                            "content": f"Sources:\n{context}\n\nQuestion: {question}",
                        },
                    ],
                },
            )
            resp.raise_for_status()
            return resp.json()["message"]["content"]

    async def _audit(self, db: AsyncSession, user_id: uuid.UUID, action: str, detail: str) -> None:
        db.add(
            AuditLog(
                id=uuid.uuid4(),
                user_id=user_id,
                action=action,
                detail=detail,
                enclave_mode=self.settings.enclave_mode,
            )
        )
        await db.commit()


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return 0.0
    return dot / (na * nb)


@lru_cache
def get_enclave() -> EnclaveRuntime:
    return EnclaveRuntime()
