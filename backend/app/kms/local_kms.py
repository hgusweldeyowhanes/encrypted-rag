from __future__ import annotations

import hashlib
import hmac
from functools import lru_cache
from typing import Optional

from app.config import ensure_master_key
from app.crypto.aes_gcm import decrypt, encrypt, generate_dek
from app.kms.interface import KMS


class LocalKMS(KMS):
    """Local envelope KMS — AES-GCM wrapping under a master key.

    Mirrors AWS KMS GenerateDataKey / Decrypt semantics for demos.
    Swap for boto3 KMS in production without changing call sites.
    """

    def __init__(self, master_key: Optional[bytes] = None) -> None:
        self._master = master_key or ensure_master_key()
        self.master_key_id = "local/master"

    def create_data_key(self, key_id: str = "master") -> tuple[bytes, bytes]:
        dek = generate_dek()
        wrapped = self.wrap(dek, key_id)
        return dek, wrapped

    def decrypt_data_key(self, encrypted_dek: bytes, key_id: str = "master") -> bytes:
        return self.unwrap(encrypted_dek, key_id)

    def wrap(self, plaintext: bytes, key_id: str, aad: Optional[bytes] = None) -> bytes:
        kek = self._kek_for(key_id)
        bound = aad or key_id.encode()
        return encrypt(plaintext, kek, aad=bound).to_bytes()

    def unwrap(self, wrapped: bytes, key_id: str, aad: Optional[bytes] = None) -> bytes:
        kek = self._kek_for(key_id)
        bound = aad or key_id.encode()
        return decrypt(wrapped, kek, aad=bound)

    def derive_user_kek(self, user_id: str, password_verifier: bytes) -> tuple[bytes, str]:
        """HKDF-like user KEK from master + user material (never store plaintext KEK)."""
        material = hmac.new(
            self._master,
            password_verifier + user_id.encode(),
            hashlib.sha256,
        ).digest()
        kek_id = f"user/{user_id}"
        return material, kek_id

    def _kek_for(self, key_id: str) -> bytes:
        if key_id in {"master", self.master_key_id, "local/master"}:
            return self._master
        # Derived KEKs for named keys
        return hmac.new(self._master, key_id.encode(), hashlib.sha256).digest()


@lru_cache
def get_kms() -> LocalKMS:
    return LocalKMS()
