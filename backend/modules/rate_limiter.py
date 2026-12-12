"""
rate_limiter.py - a small in-memory sliding-window rate limiter.

Allows at most `limit` requests per `window_seconds` for each key (the
client address). Memory is bounded: expired keys are dropped, and if there
are still too many keys the least recently used ones are discarded.
"""
import math
import threading
import time
from collections import OrderedDict, deque


class RateLimiter:
    def __init__(self, limit, window_seconds, clock=time.monotonic, max_keys=5000):
        self._limit = limit
        self._window = window_seconds
        self._clock = clock                  # tests pass a fake clock
        self._max_keys = max_keys
        self._hits = OrderedDict()           # key -> deque of request times
        self._lock = threading.Lock()        # Flask may use several threads

    def allow(self, key):
        """Return (True, 0) if the request may proceed, else (False, seconds_to_wait)."""
        now = self._clock()
        with self._lock:
            hits = self._hits.get(key)
            if hits is None:
                hits = deque()
                self._hits[key] = hits
            else:
                self._hits.move_to_end(key)
            while hits and hits[0] <= now - self._window:     # forget old requests
                hits.popleft()
            if len(hits) >= self._limit:
                return False, max(1, math.ceil(hits[0] + self._window - now))
            hits.append(now)
            self._trim(now)
            return True, 0

    def _trim(self, now):
        if len(self._hits) <= self._max_keys:
            return
        expired = [k for k, h in self._hits.items() if not h or h[-1] <= now - self._window]
        for k in expired:
            del self._hits[k]
        while len(self._hits) > self._max_keys:
            self._hits.popitem(last=False)                    # drop least recently used

    def tracked_keys(self):
        with self._lock:
            return len(self._hits)