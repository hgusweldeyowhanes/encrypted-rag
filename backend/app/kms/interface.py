from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional


class KMS(ABC):
    """Key Management Service interface (AWS KMS / local envelope root)."""

    @abstractmethod
    def create_data_key(self, key_id: str = "master") -> tuple[bytes, bytes]:
        """Return (plaintext_dek, encrypted_dek)."""

    @abstractmethod
    def decrypt_data_key(self, encrypted_dek: bytes, key_id: str = "master") -> bytes:
        ...

    @abstractmethod
    def wrap(self, plaintext: bytes, key_id: str, aad: Optional[bytes] = None) -> bytes:
        ...

    @abstractmethod
    def unwrap(self, wrapped: bytes, key_id: str, aad: Optional[bytes] = None) -> bytes:
        ...

    @abstractmethod
    def derive_user_kek(self, user_id: str, password_verifier: bytes) -> tuple[bytes, str]:
        """Return (user_kek, kek_id)."""
