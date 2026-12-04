from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.config import get_settings
from app.db.session import async_session_factory, init_db
from app.seed import seed_demo

settings = get_settings()
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("encrypted-rag")


@asynccontextmanager
async def lifespan(_: FastAPI):
    await init_db()
    async with async_session_factory() as session:
        await seed_demo(session)
    logger.info(
        "Encrypted RAG ready enclave=%s llm=%s",
        settings.enclave_mode,
        settings.llm_provider,
    )
    yield


app = FastAPI(
    title="Encrypted RAG",
    description=(
        "Private document chatbot with client-side / envelope encryption (AES-GCM + KMS), "
        "encrypted vector search inside a confidential enclave simulation, and per-user ACL."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router)


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "enclave_mode": settings.enclave_mode,
        "llm_provider": settings.llm_provider,
        "encryption": "AES-256-GCM envelope + KMS",
    }


@app.get("/")
async def root():
    return {
        "service": "encrypted-rag",
        "docs": "/docs",
        "demo_user": "demo@encrypted.local",
        "ui": "http://localhost:8201",
    }
