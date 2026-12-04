from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

from app.crypto.aes_gcm import CipherPayload, decrypt, encrypt


@dataclass
class EnvelopeBlob:
    """Wrapped DEK: DEK encrypted under a KEK (KMS or per-user key)."""

    wrapped_dek: bytes
    kek_id: str
    algorithm: str = "AES-256-GCM"

    def to_dict(self) -> dict[str, Any]:
        return {
            "wrapped_dek_b64": base64.b64encode(self.wrapped_dek).decode(),
            "kek_id": self.kek_id,
            "algorithm": self.algorithm,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EnvelopeBlob":
        return cls(
            wrapped_dek=base64.b64decode(data["wrapped_dek_b64"]),
            kek_id=data["kek_id"],
            algorithm=data.get("algorithm", "AES-256-GCM"),
        )

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


def wrap_dek(dek: bytes, kek: bytes, kek_id: str, aad: bytes | None = None) -> EnvelopeBlob:
    payload = encrypt(dek, kek, aad=aad)
    return EnvelopeBlob(wrapped_dek=payload.to_bytes(), kek_id=kek_id)


def unwrap_dek(envelope: EnvelopeBlob, kek: bytes, aad: bytes | None = None) -> bytes:
    return decrypt(CipherPayload.from_bytes(envelope.wrapped_dek), kek, aad=aad)
