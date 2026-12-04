from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True)
class CipherPayload:
    nonce: bytes
    ciphertext: bytes

    def to_bytes(self) -> bytes:
        return self.nonce + self.ciphertext

    @classmethod
    def from_bytes(cls, raw: bytes) -> "CipherPayload":
        if len(raw) < 12:
            raise ValueError("ciphertext too short")
        return cls(nonce=raw[:12], ciphertext=raw[12:])


def generate_dek() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt(plaintext: bytes, dek: bytes, aad: bytes | None = None) -> CipherPayload:
    nonce = os.urandom(12)
    aes = AESGCM(dek)
    ct = aes.encrypt(nonce, plaintext, aad)
    return CipherPayload(nonce=nonce, ciphertext=ct)


def decrypt(payload: CipherPayload | bytes, dek: bytes, aad: bytes | None = None) -> bytes:
    if isinstance(payload, bytes):
        payload = CipherPayload.from_bytes(payload)
    aes = AESGCM(dek)
    return aes.decrypt(payload.nonce, payload.ciphertext, aad)
