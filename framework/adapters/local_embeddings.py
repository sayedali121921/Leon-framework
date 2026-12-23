"""Direct Nomic GGUF embeddings for local Chroma indexing and search."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import math
import os
from pathlib import Path
import re
import threading
from typing import Any

from framework.paths import models_dir


MODEL_FILENAME = "nomic-embed-text-v1.5.Q4_K_M.gguf"
EMBEDDING_NAME = "nomic-embed-text-v1.5-gguf"
DEFAULT_EMBEDDING_CONTEXT_LENGTH = 2048


class EmbeddingError(RuntimeError):
    """Nomic embedding runtime or model could not be used."""


def resolve_model_path(model_path: str | Path | None = None) -> Path:
    """Resolve an explicit path, configured model directory, or repository fallback."""
    candidates = [Path(model_path)] if model_path else []
    if not candidates and os.environ.get("CYBER_AGENT_EMBEDDING_MODEL"):
        candidates.append(Path(os.environ["CYBER_AGENT_EMBEDDING_MODEL"]))
    if not candidates:
        candidates.extend((
            models_dir(required_files=(MODEL_FILENAME,)) / MODEL_FILENAME,
            Path(__file__).resolve().parents[2] / "models" / MODEL_FILENAME,
        ))
    for candidate in candidates:
        resolved = candidate.expanduser().resolve()
        if resolved.is_file():
            return resolved
    searched = ", ".join(str(path.expanduser()) for path in candidates)
    raise EmbeddingError(
        f"Nomic GGUF model not found. Expected {MODEL_FILENAME}; checked: {searched}. "
        "Set CYBER_AGENT_EMBEDDING_MODEL to the model file path."
    )


@lru_cache(maxsize=2)
def _create_embedding_model(model_path: str, n_ctx: int) -> Any:
    try:
        from llama_cpp import Llama
    except (ImportError, OSError) as exc:
        raise EmbeddingError(
            "Nomic embeddings require llama-cpp-python. Install the project with its [rag] dependencies."
        ) from exc
    try:
        # llama.cpp's default n_batch=512 silently truncates Llama.embed inputs
        # to 512 tokens. Its default n_ubatch=512 also makes BERT encoder decode
        # fail for longer inputs. Align both capacities with the model context.
        return Llama(
            model_path=model_path, embedding=True, n_ctx=n_ctx,
            n_batch=n_ctx, n_ubatch=n_ctx, verbose=False,
        )
    except Exception as exc:
        raise EmbeddingError(f"Could not load Nomic embedding model {model_path}: {exc}") from exc


_EMBEDDING_MODEL_LOAD_LOCK = threading.Lock()


def _load_embedding_model(model_path: str, n_ctx: int) -> Any:
    """Serialize cache misses so concurrent cold starts share one model load."""
    with _EMBEDDING_MODEL_LOAD_LOCK:
        return _create_embedding_model(model_path, n_ctx)


_load_embedding_model.cache_clear = _create_embedding_model.cache_clear
_load_embedding_model.cache_info = _create_embedding_model.cache_info


_EMBEDDING_CALL_LOCK = threading.Lock()


class NomicGGUFEmbedding:
    """Chroma embedding function with distinct Nomic document and query prompts."""

    dimension = 768

    def __init__(self, model_path: str | Path | None = None, n_ctx: int = DEFAULT_EMBEDDING_CONTEXT_LENGTH) -> None:
        if n_ctx < 512:
            raise ValueError("Nomic embedding context must be at least 512 tokens")
        self.model_path = resolve_model_path(model_path)
        self.n_ctx = n_ctx

    def __call__(self, input: list[str]) -> list[list[float]]:
        """Chroma's default embedding hook is used for indexed documents."""
        return self.embed_documents(input)

    def embed_documents(self, documents: list[str]) -> list[list[float]]:
        return self._embed(documents, "search_document: ")

    def embed_queries(self, queries: list[str]) -> list[list[float]]:
        return self._embed(queries, "search_query: ")

    def _embed(self, texts: list[str], prefix: str) -> list[list[float]]:
        if not texts:
            return []
        model = _load_embedding_model(str(self.model_path), self.n_ctx)
        try:
            with _EMBEDDING_CALL_LOCK:
                response = model.create_embedding([prefix + text for text in texts])
        except Exception as exc:
            raise EmbeddingError(f"Nomic embedding failed for {len(texts)} text(s): {exc}") from exc
        try:
            vectors = [item["embedding"] for item in response["data"]]
            if len(vectors) != len(texts) or any(len(vector) != self.dimension for vector in vectors):
                raise ValueError("unexpected Nomic vector count or dimension")
            normalized = []
            for vector in vectors:
                values = [float(value) for value in vector]
                norm = math.sqrt(sum(value * value for value in values))
                if not norm:
                    raise ValueError("Nomic returned a zero vector")
                normalized.append([value / norm for value in values])
            return normalized
        except (KeyError, TypeError, ValueError) as exc:
            raise EmbeddingError(f"Nomic returned invalid embedding data: {exc}") from exc

    def name(self) -> str:
        return EMBEDDING_NAME

    def get_config(self) -> dict[str, object]:
        return {"model_path": str(self.model_path), "n_ctx": self.n_ctx}

    @staticmethod
    def build_from_config(config: dict[str, object]) -> "NomicGGUFEmbedding":
        return NomicGGUFEmbedding(str(config["model_path"]), int(config.get("n_ctx", DEFAULT_EMBEDDING_CONTEXT_LENGTH)))


class ExplicitHashEmbedding:
    """Deterministic, visibly degraded embedding used only after explicit opt-in."""

    dimension = 768
    _token = re.compile(r"[a-z0-9_]+", re.IGNORECASE)

    def __call__(self, input: list[str]) -> list[list[float]]:
        return self.embed_documents(input)

    def embed_documents(self, documents: list[str]) -> list[list[float]]:
        return [self._vector(document) for document in documents]

    def embed_queries(self, queries: list[str]) -> list[list[float]]:
        return [self._vector(query) for query in queries]

    def _vector(self, text: str) -> list[float]:
        vector = [0.0] * self.dimension
        words = [word.casefold() for word in self._token.findall(text)]
        features = words + [word[index:index + 3] for word in words for index in range(max(0, len(word) - 2))]
        for feature in features:
            digest = hashlib.sha256(feature.encode("utf-8")).digest()
            index = int.from_bytes(digest[:4], "little") % self.dimension
            vector[index] += 1.0 if digest[4] & 1 else -1.0
        norm = math.sqrt(sum(value * value for value in vector))
        return [value / norm for value in vector] if norm else vector

    def name(self) -> str:
        return "explicit-hash-v1"

    def get_config(self) -> dict[str, object]:
        return {"dimension": self.dimension, "mode": self.name()}
