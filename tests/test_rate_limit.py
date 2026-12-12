"""Tests for the rate limiter and its use in the API."""
import io
from pathlib import Path

import pytest

import config
from app import create_app
from modules.rate_limiter import RateLimiter

CERT_DIR = Path(__file__).resolve().parent / "certs"


def upload(client):
    path = CERT_DIR / "valid_selfsigned.pem"
    if not path.exists():
        pytest.fail("valid_selfsigned.pem is missing. Run: python tests\\generate_test_certs.py")
    data = {"file": (io.BytesIO(path.read_bytes()), "cert.pem")}
    return client.post("/api/analyze/upload", data=data, content_type="multipart/form-data")


# ---------- the limiter itself (fake clock, no waiting) ----------

def test_allows_up_to_the_limit_then_blocks():
    now = [0.0]
    limiter = RateLimiter(3, 60, clock=lambda: now[0])
    assert all(limiter.allow("a")[0] for _ in range(3))
    allowed, retry = limiter.allow("a")
    assert allowed is False and 1 <= retry <= 60


def test_window_expires():
    now = [0.0]
    limiter = RateLimiter(1, 60, clock=lambda: now[0])
    assert limiter.allow("a")[0] is True
    now[0] = 59
    assert limiter.allow("a")[0] is False
    now[0] = 61
    assert limiter.allow("a")[0] is True


def test_each_client_has_its_own_budget():
    now = [0.0]
    limiter = RateLimiter(1, 60, clock=lambda: now[0])
    assert limiter.allow("a")[0] is True
    assert limiter.allow("a")[0] is False
    assert limiter.allow("b")[0] is True


def test_retry_after_counts_down():
    now = [0.0]
    limiter = RateLimiter(1, 60, clock=lambda: now[0])
    limiter.allow("a")
    now[0] = 10
    assert limiter.allow("a") == (False, 50)


def test_memory_stays_bounded():
    limiter = RateLimiter(5, 60, clock=lambda: 0.0, max_keys=10)
    for i in range(30):
        limiter.allow(f"client{i}")
    assert limiter.tracked_keys() <= 10


# ---------- the limiter inside the API ----------

def test_upload_endpoint_is_rate_limited(monkeypatch):
    monkeypatch.setattr(config, "RATE_LIMITS", {"/api/analyze/upload": (2, 60)})
    client = create_app({"TESTING": True}).test_client()
    responses = [upload(client) for _ in range(3)]
    assert [r.status_code for r in responses] == [200, 200, 429]
    assert int(responses[2].headers["Retry-After"]) >= 1
    assert responses[2].get_json()["code"] == "RATE_LIMITED"
    assert client.get("/api/health").status_code == 200       # other routes unaffected


def test_domain_endpoint_is_rate_limited(monkeypatch):
    monkeypatch.setattr(config, "RATE_LIMITS", {"/api/analyze/domain": (1, 60)})
    client = create_app({"TESTING": True}).test_client()
    first = client.post("/api/analyze/domain", json={})
    second = client.post("/api/analyze/domain", json={})
    assert first.status_code == 400          # reached the view (permission missing)
    assert second.status_code == 429         # blocked before the view ran


def test_rate_limit_can_be_switched_off(monkeypatch):
    monkeypatch.setattr(config, "RATE_LIMITS", {"/api/analyze/upload": (1, 60)})
    client = create_app({"TESTING": True, "RATE_LIMIT_ENABLED": False}).test_client()
    assert [upload(client).status_code for _ in range(2)] == [200, 200]


def test_rate_limiting_is_on_by_default():
    assert create_app({"TESTING": True}).config["RATE_LIMIT_ENABLED"] is True
    assert set(config.RATE_LIMITS) == {"/api/analyze/domain", "/api/analyze/upload"}