"""Embedding backends.

* SentenceTransformerEmbedder - the real semantic embedder (default).
* HashingEmbedder - a deterministic LEXICAL fallback (scikit-learn feature hashing).
  It is not semantic; it exists for offline unit tests and as an explicitly
  labelled fallback when the transformer model cannot be downloaded.
"""

from __future__ import annotations

from typing import Protocol

import numpy as np


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, texts: list[str]) -> np.ndarray: ...


def _normalize(x: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(x, axis=1, keepdims=True)
    return (x / np.where(norms > 0, norms, 1.0)).astype("float32")


class SentenceTransformerEmbedder:
    def __init__(self, model_name: str = "sentence-transformers/all-MiniLM-L6-v2", device: str = "cpu"):
        from sentence_transformers import SentenceTransformer

        self._model = SentenceTransformer(model_name, device=device)
        self.name = f"sentence-transformers:{model_name}"
        dim_fn = getattr(self._model, "get_embedding_dimension", None) or \
            self._model.get_sentence_embedding_dimension
        self.dim = int(dim_fn())

    def embed(self, texts: list[str]) -> np.ndarray:
        vecs = self._model.encode(texts, batch_size=64, show_progress_bar=False, convert_to_numpy=True,
                                  normalize_embeddings=True)
        return np.asarray(vecs, dtype="float32")


class HashingEmbedder:
    """Lexical fallback: word uni/bi-gram hashing + L2 normalisation. NOT semantic."""

    def __init__(self, dim: int = 2048):
        from sklearn.feature_extraction.text import HashingVectorizer

        self._vec = HashingVectorizer(n_features=dim, ngram_range=(1, 2), alternate_sign=False,
                                      norm=None, stop_words="english")
        self.name = f"hashing-lexical-fallback:{dim}"
        self.dim = dim

    def embed(self, texts: list[str]) -> np.ndarray:
        m = self._vec.transform(texts)
        m.data = np.log1p(m.data)
        return _normalize(m.toarray())


def make_embedder(backend: str, model_name: str) -> Embedder:
    if backend == "hashing":
        return HashingEmbedder()
    return SentenceTransformerEmbedder(model_name)
