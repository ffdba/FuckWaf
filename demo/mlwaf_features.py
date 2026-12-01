from __future__ import annotations

import zlib

import numpy as np


FEATURE_DIM = 4096
NGRAMS = (2, 3, 4, 5)
WINDOW_BYTES = 4096


def extract_features(text: str) -> np.ndarray:
    value = text.lower()
    vector = np.zeros(FEATURE_DIM, dtype=np.float32)
    for ngram_size in NGRAMS:
        for index in range(max(0, len(value) - ngram_size + 1)):
            token = value[index : index + ngram_size].encode("utf-8", errors="ignore")
            bucket = zlib.crc32(token) & (FEATURE_DIM - 1)
            vector[bucket] += 1.0
    norm = float(np.linalg.norm(vector))
    if norm > 0:
        vector /= norm
    return vector


def feature_matrix(texts: list[str]) -> np.ndarray:
    return np.stack([extract_features(text) for text in texts]).astype(np.float32)
