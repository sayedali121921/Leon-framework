"""Deterministic local embedding function with no model downloads."""

from __future__ import annotations

import hashlib
import re


class LocalHashEmbedding:
    """Small bag-of-words embedding for offline snapshots; refresh after switching."""

    dimension = 384

    def __call__(self, input: list[str]) -> list[list[float]]:
        vectors = []
        for text in input:
            vector = [0.0] * self.dimension
            for token in re.findall(r"[a-z0-9_.:-]+", text.casefold()):
                digest = hashlib.sha256(token.encode("utf-8")).digest()
                index = int.from_bytes(digest[:4], "little") % self.dimension
                vector[index] += 1.0 if digest[4] & 1 else -1.0
            norm = sum(value * value for value in vector) ** 0.5 or 1.0
            vectors.append([value / norm for value in vector])
        return vectors

    def name(self) -> str:
        return "cyber-agent-local-hash-v1"

    def get_config(self) -> dict[str, object]:
        return {"dimension": self.dimension}

    @staticmethod
    def build_from_config(config: dict[str, object]) -> "LocalHashEmbedding":
        if config.get("dimension") != LocalHashEmbedding.dimension:
            raise ValueError("unsupported local embedding dimension")
        return LocalHashEmbedding()
