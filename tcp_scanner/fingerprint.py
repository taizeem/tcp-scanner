"""Safe, passive-first service fingerprinting based on banners and a single HTTP HEAD probe."""

from __future__ import annotations

import asyncio
import logging
import re
import struct
from dataclasses import dataclass

from tcp_scanner.config import (
    BANNER_DISPLAY_CHARS,
    BANNER_MAX_BYTES,
    BANNER_TIMEOUT,
    PASSIVE_BANNER_WAIT,
)
from tcp_scanner.services import UNKNOWN_SERVICE, lookup_service

log = logging.getLogger(__name__)

HTTP_PROBE = b"HEAD / HTTP/1.0\r\nUser-Agent: tcp-scanner\r\nAccept: */*\r\n\r\n"

_BINARY_PROTOCOLS = {"ssl/tls", "mysql", "telnet"}
_SERVER_HEADER = re.compile(r"^server:[ \t]*(.+)$", re.IGNORECASE | re.MULTILINE)
_HTTP_STATUS = re.compile(r"HTTP/\d(\.\d)? \d{3}")
_FTP_GREETING = re.compile(r"^220[ -].*\bftp", re.IGNORECASE)
_SMTP_GREETING = re.compile(r"^220[ -].*\be?smtp\b", re.IGNORECASE)
_MYSQL_VERSION = re.compile(r"[\x20-\x7e]{1,64}")


@dataclass(frozen=True)
class ServiceInfo:
    """What was learned about the service behind an open port."""

    name: str
    banner: str | None = None
    version: str | None = None
    confidence: str = "none"  # high | medium | low | none
    method: str = "none"  # banner | probe | port-hint | none


@dataclass(frozen=True)
class Signature:
    name: str
    version: str | None
    confidence: str


def sanitize_banner(data: bytes, limit: int = BANNER_DISPLAY_CHARS) -> str | None:
    """Turn raw bytes into a printable, single-line, length-limited string."""
    if not data:
        return None
    text = data[:BANNER_MAX_BYTES].decode("utf-8", errors="replace")
    cleaned = "".join(
        ch if ch.isprintable() else (" " if ch in "\r\n\t" else ".") for ch in text
    )
    cleaned = " ".join(cleaned.split())
    return cleaned[:limit] or None


def parse_tls_record(data: bytes) -> bool:
    """True if data starts with a plausible TLS/SSL record header."""
    if len(data) < 5:
        return False
    content_type, version, length = struct.unpack("!BHH", data[:5])
    return content_type in (20, 21, 22, 23) and 0x0300 <= version <= 0x0304 and length <= 18432


def parse_mysql_handshake(data: bytes) -> str | None:
    """Return the server version if data looks like a MySQL/MariaDB initial handshake."""
    if len(data) < 7:
        return None
    payload_length = struct.unpack("<I", data[:3] + b"\x00")[0]
    sequence_id = data[3]
    if sequence_id != 0 or data[4] != 0x0A or not 2 <= payload_length <= 4096:
        return None
    end = data.find(b"\x00", 5)
    if end == -1:
        return None
    try:
        version = data[5:end].decode("ascii")
    except UnicodeDecodeError:
        return None
    return version if _MYSQL_VERSION.fullmatch(version) else None


def identify_banner(data: bytes) -> Signature | None:
    """Identify a protocol from the first bytes a server sent, or None if unrecognized."""
    if not data:
        return None

    if parse_tls_record(data):
        return Signature("ssl/tls", None, "high")

    mysql_version = parse_mysql_handshake(data)
    if mysql_version:
        return Signature("mysql", mysql_version, "high")

    if len(data) >= 3 and data[0] == 0xFF and data[1] in (0xFB, 0xFC, 0xFD, 0xFE):
        return Signature("telnet", None, "medium")

    text = data[:BANNER_MAX_BYTES].decode("latin-1")
    lines = text.splitlines()
    first = lines[0].strip() if lines else ""

    if first.startswith("SSH-"):
        parts = first.split("-", 2)
        return Signature("ssh", parts[2] if len(parts) == 3 else None, "high")

    if _HTTP_STATUS.match(first):
        header = _SERVER_HEADER.search(text)
        return Signature("http", header.group(1).strip() if header else None, "high")

    if first.startswith("RFB "):
        return Signature("vnc", first[4:].strip() or None, "high")

    if _FTP_GREETING.match(first):
        return Signature("ftp", first[4:].strip() or None, "medium")

    if _SMTP_GREETING.match(first):
        return Signature("smtp", first[4:].strip() or None, "medium")

    if first.startswith("+OK"):
        return Signature("pop3", first[3:].strip() or None, "medium")

    if first.startswith("* OK") or first.startswith("* PREAUTH"):
        return Signature("imap", first[2:].strip() or None, "medium")

    if first.startswith(("-ERR unknown command", "-NOAUTH", "-DENIED")):
        return Signature("redis", None, "medium")

    return None


def build_service_info(port: int, data: bytes, method: str) -> ServiceInfo:
    """Combine banner evidence with a low-confidence port hint as a last resort."""
    signature = identify_banner(data)
    banner = sanitize_banner(data)
    if signature is not None:
        if signature.name in _BINARY_PROTOCOLS:
            banner = None
        return ServiceInfo(signature.name, banner, signature.version, signature.confidence, method)

    hint = lookup_service(port)
    if hint:
        return ServiceInfo(hint, banner, None, "low", "port-hint")
    return ServiceInfo(UNKNOWN_SERVICE, banner, None, "none", "none")


async def _read_some(reader: asyncio.StreamReader, timeout: float) -> bytes:
    """Read up to BANNER_MAX_BYTES; return b'' on timeout, EOF or connection errors."""
    try:
        return await asyncio.wait_for(reader.read(BANNER_MAX_BYTES), timeout=timeout)
    except (asyncio.TimeoutError, OSError):
        return b""


class ServiceFingerprinter:
    """Inspector: listen briefly for a greeting, then (optionally) send one HTTP HEAD request."""

    def __init__(
        self,
        banner_timeout: float = BANNER_TIMEOUT,
        passive_wait: float = PASSIVE_BANNER_WAIT,
        send_probe: bool = True,
    ) -> None:
        self.banner_timeout = banner_timeout
        self.passive_wait = min(passive_wait, banner_timeout)
        self.send_probe = send_probe

    async def __call__(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int
    ) -> ServiceInfo:
        data = await _read_some(reader, self.passive_wait)
        method = "banner"
        if not data and self.send_probe:
            data = await self._probe(reader, writer)
            method = "probe"
        return build_service_info(port, data, method)

    async def _probe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bytes:
        try:
            writer.write(HTTP_PROBE)
            await asyncio.wait_for(writer.drain(), timeout=self.banner_timeout)
        except (asyncio.TimeoutError, OSError):
            return b""
        return await _read_some(reader, self.banner_timeout)