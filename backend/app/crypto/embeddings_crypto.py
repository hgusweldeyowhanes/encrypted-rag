from __future__ import annotations

import struct

import numpy as np

from app.crypto.aes_gcm import CipherPayload, decrypt, encrypt


def _pack_vector(vec: list[float]) -> bytes:
    arr = np.asarray(vec, dtype=np.float32)
    return arr.tobytes()


def _unpack_vector(raw: bytes) -> list[float]:
    arr = np.frombuffer(raw, dtype=np.float32)
    return arr.astype(float).tolist()


def encrypt_embedding(vec: list[float], dek: bytes, aad: bytes | None = None) -> bytes:
    """Encrypt embedding bytes with AES-GCM (same DEK as document content)."""
    packed = _pack_vector(vec)
    # prefix dim for validation
    header = struct.pack(">I", len(vec))
    return encrypt(header + packed, dek, aad=aad).to_bytes()


def decrypt_embedding(blob: bytes, dek: bytes, aad: bytes | None = None) -> list[float]:
    raw = decrypt(CipherPayload.from_bytes(blob), dek, aad=aad)
    (dim,) = struct.unpack(">I", raw[:4])
    vec = _unpack_vector(raw[4:])
    if len(vec) != dim:
        raise ValueError("embedding dimension mismatch")
    return vec
