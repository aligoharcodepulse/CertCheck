"""Tests for the SSRF guard (no internet needed)."""
import ipaddress
import socket

import pytest

from modules.ssrf_guard import (ScanError, blocked_reason,
                                resolve_public_addresses, validate_target)


def blocked(text):
    return blocked_reason(ipaddress.ip_address(text)) is not None


def test_private_and_special_ipv4_are_blocked():
    for text in ["127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1",
                 "169.254.169.254", "0.0.0.0", "100.64.0.1", "224.0.0.1",
                 "240.0.0.1", "192.0.2.1", "198.51.100.1"]:
        assert blocked(text), text


def test_ipv6_special_addresses_are_blocked():
    for text in ["::1", "::", "fe80::1", "fc00::1", "::ffff:127.0.0.1",
                 "::ffff:10.0.0.1", "2002:7f00:1::"]:
        assert blocked(text), text


def test_public_addresses_are_allowed():
    for text in ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"]:
        assert not blocked(text), text


def test_validate_accepts_normal_domain():
    assert validate_target("Example.COM.") == ("example.com", False)


def test_validate_accepts_public_ip_literal():
    assert validate_target("8.8.8.8") == ("8.8.8.8", True)


def test_validate_rejects_local_and_tricky_names():
    for text in ["localhost", "foo.localhost", "127.1", "0x7f.1", "2130706433",
                 "intranet", "printer.local", "db.internal",
                 "http://example.com", "example.com:443", "example.com/path"]:
        with pytest.raises(ScanError):
            validate_target(text)


def test_validate_rejects_non_text_and_empty():
    for value in [None, 123, "", "   "]:
        with pytest.raises(ScanError) as exc:
            validate_target(value)
        assert exc.value.code == "INVALID_INPUT"


def test_resolve_public_address_ok(fake_dns):
    fake_dns("93.184.216.34")
    assert resolve_public_addresses("example.com") == ["93.184.216.34"]


def test_resolve_blocks_name_that_points_to_loopback(fake_dns):
    fake_dns("127.0.0.1")
    with pytest.raises(ScanError) as exc:
        resolve_public_addresses("innocent-looking.example.com")
    assert exc.value.code == "BLOCKED_TARGET"


def test_resolve_blocks_mixed_answers(fake_dns):
    fake_dns("93.184.216.34", "10.0.0.5")       # one public, one private
    with pytest.raises(ScanError) as exc:
        resolve_public_addresses("example.com")
    assert exc.value.code == "BLOCKED_TARGET"


def test_resolve_blocks_ipv4_mapped_ipv6(fake_dns):
    fake_dns("::ffff:127.0.0.1")
    with pytest.raises(ScanError):
        resolve_public_addresses("example.com")


def test_resolve_dns_failure(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror("no such host")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(ScanError) as exc:
        resolve_public_addresses("does-not-exist.example")
    assert exc.value.code == "DNS_FAILED"


def test_resolve_ip_literal_loopback_blocked():
    with pytest.raises(ScanError) as exc:
        resolve_public_addresses("127.0.0.1", is_ip=True)
    assert exc.value.code == "BLOCKED_TARGET"


def test_blocked_message_does_not_reveal_the_address(fake_dns):
    fake_dns("10.1.2.3")
    with pytest.raises(ScanError) as exc:
        resolve_public_addresses("example.com")
    assert "10.1.2.3" not in exc.value.message