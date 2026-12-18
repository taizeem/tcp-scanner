"""High-level orchestration: resolve, authorize, scan, handle interrupts, build the result."""

from __future__ import annotations

import asyncio
import logging
import signal
import time
from collections.abc import Callable, Sequence

from tcp_scanner.config import ScanConfig
from tcp_scanner.connection import ConnectionResult
from tcp_scanner.fingerprint import ServiceFingerprinter
from tcp_scanner.resolver import resolve_target_async
from tcp_scanner.results import ScanResult, port_result_from_connection, utc_now_iso
from tcp_scanner.safety import ensure_authorized
from tcp_scanner.scanner import Scanner

log = logging.getLogger(__name__)

_SIGNALS = (signal.SIGINT, signal.SIGTERM)


def _install_handlers(loop: asyncio.AbstractEventLoop, callback: Callable[[], None]) -> list[signal.Signals]:
    installed: list[signal.Signals] = []
    try:
        for sig in _SIGNALS:
            loop.add_signal_handler(sig, callback)
            installed.append(sig)
    except (NotImplementedError, RuntimeError, ValueError):
        log.debug("signal handlers unavailable in this context")
    return installed


def _remove_handlers(loop: asyncio.AbstractEventLoop, installed: list[signal.Signals]) -> None:
    for sig in installed:
        try:
            loop.remove_signal_handler(sig)
        except (NotImplementedError, RuntimeError, ValueError):
            pass


async def run_scan(
    target: str,
    ports: Sequence[int],
    config: ScanConfig,
    *,
    on_result: Callable[[ConnectionResult], None] | None = None,
) -> ScanResult:
    """Run a complete scan. Ctrl+C (SIGINT) or SIGTERM stops it cleanly and returns partial results."""
    resolved = await resolve_target_async(target, prefer_ipv6=config.prefer_ipv6)
    ensure_authorized(resolved, config.allow_public)

    inspector = (
        ServiceFingerprinter(banner_timeout=config.banner_timeout, send_probe=config.send_probe)
        if config.grab_banners
        else None
    )
    scanner = Scanner(
        timeout=config.timeout,
        concurrency=config.concurrency,
        inspector=inspector,
        on_result=on_result,
    )

    started_at = utc_now_iso()
    started = time.perf_counter()
    interrupted = False

    loop = asyncio.get_running_loop()
    scan_task = asyncio.ensure_future(scanner.scan(resolved.address, ports))

    def _interrupt() -> None:
        nonlocal interrupted
        interrupted = True
        scan_task.cancel()

    installed = _install_handlers(loop, _interrupt)
    try:
        await scan_task
    except asyncio.CancelledError:
        if not interrupted:
            raise  # cancelled by the caller, not by a signal
    finally:
        _remove_handlers(loop, installed)

    return ScanResult(
        target=resolved.original,
        address=resolved.address,
        ip_version=resolved.ip_version,
        hostname=resolved.hostname,
        started_at=started_at,
        finished_at=utc_now_iso(),
        duration_seconds=round(time.perf_counter() - started, 3),
        config=config.to_dict(),
        ports=[port_result_from_connection(r) for r in scanner.results],
        ports_requested=len(set(ports)),
        interrupted=interrupted,
    )