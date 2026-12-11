"""
report_cache.py - keeps recent analysis results in MEMORY so a PDF can be
built from what the SERVER really analyzed (never from browser-supplied data).

Nothing is written to disk. Entries expire, and the oldest are dropped when
the cache is full.
"""
import secrets
import threading
import time
from collections import OrderedDict

from config import REPORT_CACHE_MAX, REPORT_TTL_SECONDS


class ReportCache:
    def __init__(self, max_items=REPORT_CACHE_MAX, ttl_seconds=REPORT_TTL_SECONDS,
                 clock=time.monotonic):
        self._items = OrderedDict()          # token -> (expiry time, report)
        self._max = max_items
        self._ttl = ttl_seconds
        self._clock = clock                  # tests pass a fake clock
        self._lock = threading.Lock()        # Flask may use several threads

    def _purge(self):
        now = self._clock()
        for token in [t for t, (expiry, _) in self._items.items() if expiry <= now]:
            del self._items[token]

    def put(self, report) -> str:
        """Store a report and return its unguessable id."""
        with self._lock:
            self._purge()
            token = secrets.token_urlsafe(16)            # 128 bits of randomness
            self._items[token] = (self._clock() + self._ttl, report)
            while len(self._items) > self._max:
                self._items.popitem(last=False)          # drop the oldest
            return token

    def get(self, token):
        """Return the report, or None if unknown or expired."""
        with self._lock:
            self._purge()
            entry = self._items.get(token)
            return entry[1] if entry else None