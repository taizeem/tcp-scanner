import asyncio
import struct

import pytest

from tcp_scanner.connection import PortState, attempt_connection
from tcp_scanner.fingerprint import (
    ServiceFingerprinter,
    build_service_info,
    identify_banner,
    parse_mysql_handshake,
    parse_tls_record,
    sanitize_banner,
)
from tcp_scanner.scanner import Scanner


def _mysql_packet(version: bytes = b"8.0.36") -> bytes:
    payload = b"\x0a" + version + b"\x00" + b"\x00" * 20
    return struct.pack("<I", len(payload))[:3] + b"\x00" + payload


TLS_ALERT = struct.pack("!BHH", 21, 0x0303, 2) + b"\x02\x28"


def test_ssh():
    sig = identify_banner(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n")
    assert (sig.name, sig.version, sig.confidence) == ("ssh", "OpenSSH_9.6p1 Ubuntu-3", "high")


def test_http_with_server_header():
    sig = identify_banner(b"HTTP/1.0 200 OK\r\nServer: nginx/1.24\r\n\r\n")
    assert (sig.name, sig.version) == ("http", "nginx/1.24")


def test_http_without_server_header():
    assert identify_banner(b"HTTP/1.1 400 Bad Request\r\n\r\n").name == "http"


@pytest.mark.parametrize(
    "banner, name",
    [
        (b"220 (vsFTPd 3.0.5) ftp ready\r\n", "ftp"),
        (b"220 mail.example.com ESMTP Postfix\r\n", "smtp"),
        (b"+OK Dovecot ready.\r\n", "pop3"),
        (b"* OK [CAPABILITY IMAP4rev1] ready\r\n", "imap"),
        (b"RFB 003.008\n", "vnc"),
        (b"-ERR unknown command 'HEAD'\r\n", "redis"),
        (b"\xff\xfd\x18\xff\xfd\x20", "telnet"),
    ],
)
def test_text_protocols(banner, name):
    assert identify_banner(banner).name == name


def test_tls_record_detection():
    assert parse_tls_record(TLS_ALERT)
    assert identify_banner(TLS_ALERT).name == "ssl/tls"
    assert not parse_tls_record(b"HTTP/")


def test_mysql_handshake():
    assert parse_mysql_handshake(_mysql_packet()) == "8.0.36"
    assert identify_banner(_mysql_packet(b"5.5.5-10.11.6-MariaDB")).name == "mysql"
    assert parse_mysql_handshake(b"\x00\x00\x00\x00\x0a") is None


def test_unrecognized_and_empty():
    assert identify_banner(b"") is None
    assert identify_banner(b"hello there") is None


def test_sanitize_banner():
    assert sanitize_banner(b"") is None
    assert sanitize_banner(b"a\r\nb\x00c\x1b") == "a b.c."
    assert len(sanitize_banner(b"x" * 5000)) == 512


def test_build_info_prefers_banner_over_port_hint():
    info = build_service_info(22, b"HTTP/1.1 200 OK\r\n\r\n", "banner")
    assert (info.name, info.method, info.confidence) == ("http", "banner", "high")


def test_build_info_port_hint_is_low_confidence():
    info = build_service_info(22, b"", "probe")
    assert (info.name, info.method, info.confidence) == ("ssh", "port-hint", "low")


def test_build_info_unknown():
    info = build_service_info(50000, b"", "probe")
    assert (info.name, info.method, info.confidence) == ("unknown", "none", "none")


def test_build_info_binary_protocols_hide_banner():
    assert build_service_info(443, TLS_ALERT, "probe").banner is None


async def _fingerprint(port, **kwargs):
    _, conn = await attempt_connection("127.0.0.1", port, 1.0)
    assert conn is not None
    try:
        fp = ServiceFingerprinter(banner_timeout=0.5, passive_wait=0.2, **kwargs)
        return await fp(conn.reader, conn.writer, port)
    finally:
        await conn.close()


async def test_passive_ssh_banner(start_server):
    async def handler(reader, writer):
        try:
            writer.write(b"SSH-2.0-TestSSH_1.0\r\n")
            await writer.drain()
            await reader.read()
        except OSError:
            pass
        finally:
            writer.close()

    info = await _fingerprint(await start_server(handler))
    assert (info.name, info.version, info.method) == ("ssh", "TestSSH_1.0", "banner")


async def test_http_probe(start_server):
    async def handler(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.0 200 OK\r\nServer: testsrv/1.0\r\n\r\n")
            await writer.drain()
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            writer.close()

    info = await _fingerprint(await start_server(handler))
    assert (info.name, info.version, info.method) == ("http", "testsrv/1.0", "probe")


async def test_silent_service_is_unknown(open_port):
    info = await _fingerprint(open_port)
    assert (info.name, info.method) == ("unknown", "none")


async def test_passive_only_mode_sends_no_probe(start_server):
    async def handler(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.0 200 OK\r\n\r\n")
            await writer.drain()
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            writer.close()

    info = await _fingerprint(await start_server(handler), send_probe=False)
    assert info.name == "unknown"


async def test_scanner_with_fingerprinter(start_server):
    async def handler(reader, writer):
        try:
            writer.write(b"SSH-2.0-TestSSH_1.0\r\n")
            await writer.drain()
            await reader.read()
        except OSError:
            pass
        finally:
            writer.close()

    port = await start_server(handler)
    scanner = Scanner(timeout=1.0, inspector=ServiceFingerprinter(banner_timeout=0.5, passive_wait=0.2))
    results = await scanner.scan("127.0.0.1", [port])
    assert results[0].state is PortState.OPEN
    assert results[0].inspection.name == "ssh"