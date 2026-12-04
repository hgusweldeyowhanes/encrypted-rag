from __future__ import annotations

import hashlib
import re

import numpy as np

from app.config import get_settings

TOKEN_RE = re.compile(r"[a-z0-9]+", re.I)


def embed_texts(texts: list[str]) -> list[list[float]]:
    return [embed_one(t) for t in texts]


def embed_one(text: str) -> list[float]:
    dim = get_settings().embedding_dim
    vec = np.zeros(dim, dtype=np.float64)
    tokens = TOKEN_RE.findall(text.lower())
    if not tokens:
        return vec.tolist()
    for tok in tokens:
        h = int(hashlib.md5(tok.encode()).hexdigest(), 16)
        idx = h % dim
        sign = 1.0 if (h >> 8) & 1 else -1.0
        vec[idx] += sign
    norm = np.linalg.norm(vec)
    if norm > 0:
        vec /= norm
    return vec.astype(float).tolist()
