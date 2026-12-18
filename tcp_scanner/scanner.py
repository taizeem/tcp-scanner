"""Concurrent scanning with a bounded worker pool and graceful cancellation."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import replace

from tcp_scanner.config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_TIMEOUT,
    INSPECT_TIMEOUT_CEILING,
    validate_concurrency,
    validate_timeout,
)
from tcp_scanner.connection import ConnectionResult, OpenConnection, attempt_connection
from tcp_scanner.ports import MAX_PORT, MIN_PORT

try:  # POSIX only; used to stay below the process file-descriptor limit
    import resource
except ImportError:  # pragma: no cover
    resource = None  # type: ignore[assignment]

log = logging.getLogger(__name__)

# Called with (reader, writer, port) on an open connection; its return value is stored on the result.
Inspector = Callable[[asyncio.StreamReader, asyncio.StreamWriter, int], Awaitable[object]]
ResultCallback = Callable[[ConnectionResult], None]

FD_RESERVE = 64  # descriptors kept free for DNS, logging, export, etc.


def fd_limited_concurrency(requested: int) -> int:
    """Lower the requested concurrency if it would exhaust the file-descriptor limit."""
    if resource is None:
        return requested
    try:
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (ValueError, OSError):
        return requested
    if soft == resource.RLIM_INFINITY:
        return requested
    allowed = max(1, soft - FD_RESERVE)
    if requested > allowed:
        log.warning("Reducing concurrency from %d to %d (open-file limit %d)", requested, allowed, soft)
        return allowed
    return requested


class Scanner:
    """Scans ports of one host using at most `concurrency` simultaneous connections."""

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        concurrency: int = DEFAULT_CONCURRENCY,
        inspector: Inspector | None = None,
        inspect_timeout: float = INSPECT_TIMEOUT_CEILING,
        on_result: ResultCallback | None = None,
    ) -> None:
        self.timeout = validate_timeout(timeout)
        self.concurrency = fd_limited_concurrency(validate_concurrency(concurrency))
        self.inspector = inspector
        self.inspect_timeout = inspect_timeout
        self.on_result = on_result
        self._results: dict[int, ConnectionResult] = {}

    @property
    def results(self) -> list[ConnectionResult]:
        """Results collected so far, sorted by port (also valid after cancellation)."""
        return [self._results[port] for port in sorted(self._results)]

    async def scan(self, host: str, ports: Sequence[int]) -> list[ConnectionResult]:
        """Scan the given ports. On cancellation all workers and sockets are cleaned up before re-raising."""
        unique = list(dict.fromkeys(ports))
        for port in unique:
            if not isinstance(port, int) or isinstance(port, bool) or not MIN_PORT <= port <= MAX_PORT:
                raise ValueError(f"invalid port: {port!r}")

        self._results = {}
        if not unique:
            return []

        queue: asyncio.Queue[int] = asyncio.Queue()
        for port in unique:
            queue.put_nowait(port)

        workers = [
            asyncio.create_task(self._worker(host, queue))
            for _ in range(min(self.concurrency, len(unique)))
        ]
        try:
            await asyncio.gather(*workers)
        except BaseException:
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            raise
        return self.results

    async def _worker(self, host: str, queue: asyncio.Queue[int]) -> None:
        while True:
            try:
                port = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            result = await self._scan_one(host, port)
            self._results[port] = result
            self._notify(result)

    async def _scan_one(self, host: str, port: int) -> ConnectionResult:
        result, connection = await attempt_connection(host, port, self.timeout)
        if connection is None:
            return result
        try:
            if self.inspector is not None:
                result = await self._inspect(result, connection)
        finally:
            await connection.close()
        return result

    async def _inspect(self, result: ConnectionResult, connection: OpenConnection) -> ConnectionResult:
        assert self.inspector is not None
        try:
            inspection = await asyncio.wait_for(
                self.inspector(connection.reader, connection.writer, result.port),
                timeout=self.inspect_timeout,
            )
        except (asyncio.TimeoutError, OSError) as exc:
            log.debug("inspection of port %d ended early: %s", result.port, exc)
            return result
        except Exception:  # noqa: BLE001 - one bad inspection must not abort the scan
            log.debug("inspector failed on port %d", result.port, exc_info=True)
            return result
        return replace(result, inspection=inspection)

    def _notify(self, result: ConnectionResult) -> None:
        if self.on_result is None:
            return
        try:
            self.on_result(result)
        except Exception:  # noqa: BLE001
            log.debug("result callback failed", exc_info=True)