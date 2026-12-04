from __future__ import annotations

import hashlib
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.models import User
from app.db.session import get_db
from app.kms import get_kms

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
bearer = HTTPBearer(auto_error=True)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def password_verifier(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 120_000, dklen=32)


def create_access_token(user_id: uuid.UUID, email: str) -> str:
    settings = get_settings()
    payload = {
        "sub": str(user_id),
        "email": email,
        "exp": datetime.now(timezone.utc) + timedelta(hours=12),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


async def get_current_user(
    creds: HTTPAuthorizationCredentials = Depends(bearer),
    db: AsyncSession = Depends(get_db),
) -> User:
    settings = get_settings()
    try:
        payload = jwt.decode(creds.credentials, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
        user_id = uuid.UUID(payload["sub"])
    except (JWTError, KeyError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


async def register_user(db: AsyncSession, email: str, password: str) -> User:
    salt = os.urandom(16)
    verifier = password_verifier(password, salt)
    kms = get_kms()
    user_kek, kek_id = kms.derive_user_kek("pending", verifier)
    # provisional id then re-derive with real id
    user_id = uuid.uuid4()
    user_kek, kek_id = kms.derive_user_kek(str(user_id), verifier)
    wrapped_user_kek = kms.wrap(user_kek, "master", aad=str(user_id).encode())
    user = User(
        id=user_id,
        email=email.lower().strip(),
        password_hash=hash_password(password),
        kek_salt=salt,
        wrapped_user_kek=wrapped_user_kek,
        kek_id=kek_id,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


def unlock_user_kek(user: User, password: str) -> bytes:
    verifier = password_verifier(password, user.kek_salt)
    kms = get_kms()
    expected, _ = kms.derive_user_kek(str(user.id), verifier)
    # Prefer KMS-wrapped copy (enclave recovers without password re-entry in session)
    try:
        return kms.unwrap(user.wrapped_user_kek, "master", aad=str(user.id).encode())
    except Exception:
        return expected


def session_user_kek_from_token_password(user: User, password: Optional[str]) -> bytes:
    """Enclave session: unwrap user KEK via KMS (password optional if already enrolled)."""
    kms = get_kms()
    if password:
        return unlock_user_kek(user, password)
    return kms.unwrap(user.wrapped_user_kek, "master", aad=str(user.id).encode())
