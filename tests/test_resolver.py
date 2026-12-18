import asyncio
import socket
import time

import pytest

from tcp_scanner import resolver
from tcp_scanner.resolver import (
    ResolutionError,
    is_valid_hostname,
    parse_ip,
    resolve_target,
    resolve_target_async,
    validate_target,
)


def _infos(*addresses):
    out = []
    for addr in addresses:
        if ":" in addr:
            out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (addr, 0, 0, 0)))
        else:
            out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, 0)))
    return out


@pytest.mark.parametrize("name", ["localhost", "example.com", "a-b.example.org", "host.", "x" * 63 + ".com"])
def test_valid_hostnames(name):
    assert is_valid_hostname(name)


@pytest.mark.parametrize(
    "name", ["", "-bad.com", "bad-.com", "a..b", "under_score.com", "has space.com", "1.2.3", "300.1.1.1", "x" * 64 + ".com", "a" * 254]
)
def test_invalid_hostnames(name):
    assert not is_valid_hostname(name)


def test_validate_target_kinds():
    assert validate_target("127.0.0.1") == "ipv4"
    assert validate_target("::1") == "ipv6"
    assert validate_target("[::1]") == "ipv6"
    assert validate_target("localhost") == "hostname"


@pytest.mark.parametrize("bad", ["", "   ", "256.256.256.256", "not a host", "1.2.3"])
def test_validate_target_rejects(bad):
    with pytest.raises(ResolutionError):
        validate_target(bad)


def test_parse_ip():
    assert parse_ip("10.0.0.1") is not None
    assert parse_ip("example.com") is None


def test_resolve_ipv4_literal_needs_no_dns():
    target = resolve_target("127.0.0.1")
    assert (target.address, target.ip_version, target.hostname) == ("127.0.0.1", 4, None)


def test_resolve_ipv6_literal():
    target = resolve_target("[::1]")
    assert (target.address, target.ip_version) == ("::1", 6)


def test_resolve_hostname_prefers_ipv4(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: _infos("2001:db8::1", "192.0.2.10"))
    target = resolve_target("example.test")
    assert target.address == "192.0.2.10"
    assert target.ip_version == 4
    assert target.hostname == "example.test"


def test_resolve_hostname_prefer_ipv6(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: _infos("192.0.2.10", "2001:db8::1"))
    target = resolve_target("example.test", prefer_ipv6=True)
    assert target.address == "2001:db8::1"
    assert target.ip_version == 6


def test_resolve_failure(monkeypatch):
    def boom(*a, **k):
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", boom)
    with pytest.raises(ResolutionError, match="cannot resolve"):
        resolve_target("missing.test")


def test_resolve_localhost():
    assert resolve_target("localhost").address in ("127.0.0.1", "::1")


async def test_resolve_async():
    assert (await resolve_target_async("127.0.0.1")).address == "127.0.0.1"


async def test_resolve_async_timeout(monkeypatch):
    def slow(host, prefer_ipv6=False):
        time.sleep(0.5)

    monkeypatch.setattr(resolver, "resolve_target", slow)
    with pytest.raises(ResolutionError, match="timed out"):
        await resolve_target_async("slow.test", dns_timeout=0.05)