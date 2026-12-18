import asyncio
import os
import signal

import pytest

from tcp_scanner import scanner as scanner_module
from tcp_scanner.config import ConfigError, ScanConfig
from tcp_scanner.connection import ConnectionResult, PortState
from tcp_scanner.runner import run_scan
from tcp_scanner.scanner import Scanner, fd_limited_concurrency


async def test_sigint_returns_partial_results(monkeypatch):
    started = asyncio.Event()

    async def fake(host, port, timeout):
        if port == 1:
            return ConnectionResult(host, port, PortState.CLOSED, error="connection refused"), None
        started.set()
        await asyncio.sleep(30)

    monkeypatch.setattr(scanner_module, "attempt_connection", fake)
    task = asyncio.create_task(run_scan("127.0.0.1", [1, 2, 3], ScanConfig(concurrency=2)))
    await asyncio.wait_for(started.wait(), timeout=5)
    os.kill(os.getpid(), signal.SIGINT)
    result = await asyncio.wait_for(task, timeout=5)
    assert result.interrupted is True
    assert [p.port for p in result.ports] == [1]
    assert result.ports_requested == 3


async def test_caller_cancellation_is_not_swallowed(monkeypatch):
    started = asyncio.Event()

    async def fake(host, port, timeout):
        started.set()
        await asyncio.sleep(30)

    monkeypatch.setattr(scanner_module, "attempt_connection", fake)
    task = asyncio.create_task(run_scan("127.0.0.1", [1], ScanConfig()))
    await asyncio.wait_for(started.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_scanned_connections_are_closed(start_server):
    closed = asyncio.Event()

    async def handler(reader, writer):
        await reader.read()  # returns only when the client closes
        closed.set()
        writer.close()

    port = await start_server(handler)
    await Scanner(timeout=1.0).scan("127.0.0.1", [port])
    await asyncio.wait_for(closed.wait(), timeout=2)


async def test_cancel_during_inspection_closes_socket(start_server):
    closed = asyncio.Event()

    async def handler(reader, writer):
        await reader.read()
        closed.set()
        writer.close()

    async def slow_inspector(reader, writer, port):
        await asyncio.sleep(30)

    port = await start_server(handler)
    task = asyncio.create_task(Scanner(timeout=1.0, inspector=slow_inspector).scan("127.0.0.1", [port]))
    await asyncio.sleep(0.3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.wait_for(closed.wait(), timeout=2)


def test_fd_limit_caps_concurrency(monkeypatch):
    if scanner_module.resource is None:
        pytest.skip("resource module unavailable")
    monkeypatch.setattr(scanner_module.resource, "getrlimit", lambda _which: (128, 4096))
    assert fd_limited_concurrency(1000) == 64
    assert fd_limited_concurrency(10) == 10


@pytest.mark.parametrize("kwargs", [{"timeout": 0}, {"timeout": 3600}, {"concurrency": 0}, {"concurrency": 10**6}])
def test_unreasonable_limits_rejected(kwargs):
    with pytest.raises(ConfigError):
        ScanConfig(**kwargs)