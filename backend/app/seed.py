from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import register_user
from app.config import get_settings
from app.db.models import Document, User
from app.ingestion.pipeline import ingest_plaintext_for_user

SAMPLE = """# Confidential HR Policy (Encrypted at Rest)

Employees may request parental leave of up to 16 weeks.
Salary bands for engineering range from L3 to L7.
The incident response hotline is +1-555-0100.
Customer PII must never leave the confidential computing boundary.
Encryption keys are managed via envelope encryption with AES-GCM and KMS.
"""


async def seed_demo(db: AsyncSession) -> None:
    settings = get_settings()
    count = await db.scalar(select(func.count()).select_from(User))
    if count:
        return
    user = await register_user(db, "demo@encrypted.local", settings.demo_password)
    await ingest_plaintext_for_user(
        db,
        user,
        title="Confidential HR Policy",
        plaintext=SAMPLE,
        password=settings.demo_password,
        metadata={"seed": True},
    )
