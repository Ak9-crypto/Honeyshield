"""Sliding-window counter, used for request flooding. In memory; thread-safe."""
from __future__ import annotations

import threading
from collections import deque
from typing import Deque, Dict


class SlidingWindow:
    def __init__(self, window_seconds: float):
        self.window = window_seconds
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, now: float) -> int:
        """Record one event and return how many events happened inside the window."""
        with self._lock:
            q = self._hits.setdefault(key, deque())
            q.append(now)
            cutoff = now - self.window
            while q and q[0] <= cutoff:
                q.popleft()
            if len(self._hits) > 20000:           # simple memory guard
                for k in [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]:
                    del self._hits[k]
            return len(q)

    def count(self, key: str, now: float) -> int:
        with self._lock:
            q = self._hits.get(key)
            if not q:
                return 0
            cutoff = now - self.window
            return sum(1 for t in q if t > cutoff)

    def clear(self, key: str):
        with self._lock:
            self._hits.pop(key, None)
