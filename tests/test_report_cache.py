"""Tests for the in-memory report cache."""
from modules.report_cache import ReportCache


def test_put_and_get():
    cache = ReportCache()
    token = cache.put({"a": 1})
    assert cache.get(token) == {"a": 1}


def test_unknown_token_returns_none():
    assert ReportCache().get("not-a-real-token") is None


def test_entries_expire():
    now = [0.0]
    cache = ReportCache(ttl_seconds=10, clock=lambda: now[0])
    token = cache.put({"a": 1})
    now[0] = 9
    assert cache.get(token) is not None
    now[0] = 11
    assert cache.get(token) is None


def test_oldest_entry_is_dropped_when_full():
    cache = ReportCache(max_items=2)
    first, second, third = cache.put({"n": 1}), cache.put({"n": 2}), cache.put({"n": 3})
    assert cache.get(first) is None
    assert cache.get(second) is not None and cache.get(third) is not None


def test_tokens_are_long_and_unique():
    cache = ReportCache()
    tokens = {cache.put({}) for _ in range(20)}
    assert len(tokens) == 20 and all(len(t) >= 20 for t in tokens)