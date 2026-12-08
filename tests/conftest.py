"""Shared pytest helpers."""
import socket

import pytest


@pytest.fixture
def fake_dns(monkeypatch):
    """Make DNS return fixed addresses, so no test needs the internet."""
    def install(*addresses):
        def fake(host, port, *args, **kwargs):
            results = []
            for a in addresses:
                if ":" in a:
                    results.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "",
                                    (a, port, 0, 0)))
                else:
                    results.append((socket.AF_INET, socket.SOCK_STREAM, 6, "",
                                    (a, port)))
            return results
        monkeypatch.setattr(socket, "getaddrinfo", fake)
    return install