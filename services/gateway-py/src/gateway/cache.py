"""AIFuzzer Semantik Tekilleştirme Önbelleği (Semantic Deduplication Cache)."""

from __future__ import annotations

import math
import re
import threading
from collections import Counter, OrderedDict
from typing import Any


def _normalize_tf_vec(text: str) -> dict[str, float]:
    tokens = re.findall(r"[a-z0-9_]+", text.lower())
    if not tokens:
        return {}
    counts = Counter(tokens)
    norm = math.sqrt(sum(c * c for c in counts.values()))
    if norm == 0.0:
        return {}
    return {tok: c / norm for tok, c in counts.items()}


def _cosine_sim(v1: dict[str, float], v2: dict[str, float]) -> float:
    if not v1 or not v2:
        return 0.0
    if len(v1) > len(v2):
        v1, v2 = v2, v1
    return sum(val * v2[k] for k, val in v1.items() if k in v2)


class SemanticDedupCache:
    """Thread-safe cosine benzerliği tabanlı semantik yanıt önbelleği."""

    def __init__(self, similarity_threshold: float = 0.95, max_entries: int = 2048):
        self.similarity_threshold = float(similarity_threshold)
        self.max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[dict[str, float], dict[str, Any]]] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def lookup(self, prompt: str) -> dict[str, Any] | None:
        if self.similarity_threshold <= 0.0 or not prompt.strip():
            return None
        vec = _normalize_tf_vec(prompt)
        with self._lock:
            if prompt in self._entries:
                self._entries.move_to_end(prompt)
                self.hits += 1
                return dict(self._entries[prompt][1])

            best_sim = 0.0
            best_payload: dict[str, Any] | None = None
            for _, (cached_vec, cached_payload) in reversed(self._entries.items()):
                sim = _cosine_sim(vec, cached_vec)
                if sim >= self.similarity_threshold and sim > best_sim:
                    best_sim = sim
                    best_payload = cached_payload
            if best_payload is not None:
                self.hits += 1
                return dict(best_payload)
            self.misses += 1
            return None

    def put(self, prompt: str, response_payload: dict[str, Any]) -> None:
        if self.similarity_threshold <= 0.0 or not prompt.strip():
            return
        vec = _normalize_tf_vec(prompt)
        with self._lock:
            if prompt in self._entries:
                self._entries.move_to_end(prompt)
            self._entries[prompt] = (vec, dict(response_payload))
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
