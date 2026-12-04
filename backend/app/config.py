from __future__ import annotations

import base64
import os
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://erag:erag@localhost:5439/erag"
    redis_url: str = "redis://localhost:6382/0"
    kms_master_key_b64: str = ""
    enclave_mode: str = "simulate"  # simulate | nitro-stub | sgx-stub
    llm_provider: str = "stub"  # stub | ollama
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:1b"
    embedding_dim: int = 384
    api_host: str = "0.0.0.0"
    api_port: int = 8200
    demo_password: str = "demo-passphrase"
    jwt_secret: str = "change-me-encrypted-rag-secret"
    jwt_algorithm: str = "HS256"
    chunk_size: int = 500
    chunk_overlap: int = 50
    retrieval_top_k: int = 5


@lru_cache
def get_settings() -> Settings:
    return Settings()


def master_key_bytes() -> bytes:
    settings = get_settings()
    if settings.kms_master_key_b64:
        raw = base64.b64decode(settings.kms_master_key_b64)
        if len(raw) != 32:
            raise RuntimeError("KMS_MASTER_KEY_B64 must decode to 32 bytes")
        return raw
    # Deterministic dev fallback — replace in production
    env = os.environ.get("KMS_MASTER_KEY_B64")
    if env:
        return base64.b64decode(env)
    return base64.b64decode("dGVzdC1tYXN0ZXIta2V5LTMyYnl0ZXMhISE=")  # 24 bytes padded below


def ensure_master_key() -> bytes:
    key = master_key_bytes()
    if len(key) < 32:
        key = (key + b"\0" * 32)[:32]
    elif len(key) > 32:
        key = key[:32]
    return key
