"""Single-port TCP connect probing with result classification and safe cleanup."""

from __future__ import annotations

import asyncio
import errno
import logging
import os
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any

from tcp_scanner.ports import MAX_PORT, MIN_PORT

log = logging.getLogger(__name__)

_CLOSED_ERRNOS = {errno.ECONNREFUSED, errno.ECONNRESET}
_UNREACHABLE_ERRNOS = {
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
    errno.ENETDOWN,
    errno.EHOSTDOWN,
    errno.EACCES,
    errno.EPERM,
    errno.ETIMEDOUT,
}
_RESOURCE_ERRNOS = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM}


class PortState(str, Enum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"  # timed out, unreachable or otherwise indeterminate

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class ConnectionResult:
    """Outcome of one connection attempt."""

    host: str
    port: int
    state: PortState
    latency_ms: float | None = None
    error: str | None = None
    inspection: Any = None  # filled by an optional inspector (service fingerprinting)


class OpenConnection:
    """An established connection that must be closed with close()."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer
        self._closed = False

    async def close(self) -> None:
        """Close the socket; safe to call more than once and safe during cancellation."""
        if self._closed:
            return
        self._closed = True
        try:
            self.writer.close()
        except Exception:  # noqa: BLE001 - cleanup must never raise
            log.debug("error closing writer", exc_info=True)
            return
        try:
            await asyncio.wait_for(self.writer.wait_closed(), timeout=1.0)
        except asyncio.TimeoutError:
            transport = self.writer.transport
            if transport is not None:
                transport.abort()
        except Exception:  # noqa: BLE001
            log.debug("error waiting for close", exc_info=True)


def classify_error(exc: BaseException) -> tuple[PortState, str]:
    """Map a connection exception to a port state and a short message."""
    # TimeoutError is a subclass of OSError, so it must be checked first.
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return PortState.FILTERED, "timed out"
    if isinstance(exc, ConnectionRefusedError):
        return PortState.CLOSED, "connection refused"
    if isinstance(exc, ConnectionResetError):
        return PortState.CLOSED, "connection reset"
    if isinstance(exc, OSError):
        code = exc.errno
        if code in _CLOSED_ERRNOS:
            return PortState.CLOSED, os.strerror(code)
        if code in _RESOURCE_ERRNOS:
            return PortState.FILTERED, f"indeterminate: local resource limit ({os.strerror(code)})"
        if code in _UNREACHABLE_ERRNOS:
            return PortState.FILTERED, os.strerror(code)
        return PortState.FILTERED, f"{type(exc).__name__}: {exc}"
    return PortState.FILTERED, f"unexpected {type(exc).__name__}: {exc}"


async def attempt_connection(
    host: str, port: int, timeout: float
) -> tuple[ConnectionResult, OpenConnection | None]:
    """Try to connect. On success the caller owns the returned OpenConnection and must close it."""
    if not isinstance(port, int) or isinstance(port, bool) or not MIN_PORT <= port <= MAX_PORT:
        raise ValueError(f"invalid port: {port!r}")

    start = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except Exception as exc:  # noqa: BLE001 - classified below; CancelledError is not an Exception
        state, message = classify_error(exc)
        return ConnectionResult(host, port, state, None, message), None

    latency = round((time.perf_counter() - start) * 1000, 2)
    return ConnectionResult(host, port, PortState.OPEN, latency), OpenConnection(reader, writer)


async def probe_port(host: str, port: int, timeout: float) -> ConnectionResult:
    """Connect, classify and immediately close."""
    result, connection = await attempt_connection(host, port, timeout)
    if connection is not None:
        await connection.close()
    return result