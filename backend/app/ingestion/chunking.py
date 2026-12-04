from __future__ import annotations

from dataclasses import dataclass

from app.config import get_settings


@dataclass
class Chunk:
    index: int
    text: str


def chunk_text(text: str) -> list[Chunk]:
    settings = get_settings()
    size = settings.chunk_size
    overlap = settings.chunk_overlap
    text = text.strip()
    if not text:
        return []
    pieces: list[Chunk] = []
    start = 0
    idx = 0
    while start < len(text):
        end = min(len(text), start + size)
        part = text[start:end].strip()
        if part:
            pieces.append(Chunk(index=idx, text=part))
            idx += 1
        if end >= len(text):
            break
        start = max(0, end - overlap)
    return pieces
