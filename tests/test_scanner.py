import asyncio

import pytest

from tcp_scanner import scanner as scanner_module
from tcp_scanner.connection import ConnectionResult, PortState
from tcp_scanner.scanner import Scanner


def _closed(host, port):
    return ConnectionResult(host, port, PortState.CLOSED, error="connection refused")


async def test_detects_open_and_closed(open_port, free_port):
    results = await Scanner(timeout=1.0, concurrency=10).scan("127.0.0.1", [open_port, free_port])
    assert {r.port: r.state for r in results} == {open_port: PortState.OPEN, free_port: PortState.CLOSED}
    assert [r.port for r in results] == sorted(r.port for r in results)


async def test_duplicate_ports_scanned_once(free_port):
    results = await Scanner(timeout=1.0).scan("127.0.0.1", [free_port, free_port])
    assert len(results) == 1


async def test_empty_port_list():
    assert await Scanner().scan("127.0.0.1", []) == []


@pytest.mark.parametrize("bad", [[0], [65536], ["80"], [True]])
async def test_invalid_ports(bad):
    with pytest.raises(ValueError):
        await Scanner().scan("127.0.0.1", bad)


async def test_concurrency_is_bounded(monkeypatch):
    in_flight = 0
    peak = 0

    async def fake(host, port, timeout):
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return _closed(host, port), None

    monkeypatch.setattr(scanner_module, "attempt_connection", fake)
    results = await Scanner(concurrency=5).scan("127.0.0.1", list(range(1, 101)))
    assert len(results) == 100
    assert peak <= 5


async def test_callback_called_for_every_port(monkeypatch):
    async def fake(host, port, timeout):
        return _closed(host, port), None

    monkeypatch.setattr(scanner_module, "attempt_connection", fake)
    seen = []
    await Scanner(concurrency=3, on_result=seen.append).scan("127.0.0.1", [1, 2, 3, 4])
    assert sorted(r.port for r in seen) == [1, 2, 3, 4]


async def test_callback_errors_do_not_break_scan(monkeypatch):
    async def fake(host, port, timeout):
        return _closed(host, port), None

    def bad(_result):
        raise RuntimeError("boom")

    monkeypatch.setattr(scanner_module, "attempt_connection", fake)
    results = await Scanner(on_result=bad).scan("127.0.0.1", [1, 2])
    assert len(results) == 2


async def test_cancellation_leaves_no_tasks(monkeypatch):
    async def hang(host, port, timeout):
        await asyncio.sleep(30)

    monkeypatch.setattr(scanner_module, "attempt_connection", hang)
    task = asyncio.create_task(Scanner(concurrency=10).scan("127.0.0.1", list(range(1, 50))))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    leftover = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
    assert leftover == []


async def test_cancellation_keeps_partial_results(monkeypatch):
    async def fake(host, port, timeout):
        if port == 1:
            return _closed(host, port), None
        await asyncio.sleep(30)

    monkeypatch.setattr(scanner_module, "attempt_connection", fake)
    scanner = Scanner(concurrency=2)
    task = asyncio.create_task(scanner.scan("127.0.0.1", [1, 2, 3]))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert [r.port for r in scanner.results] == [1]


async def test_inspector_result_attached(open_port):
    async def inspector(reader, writer, port):
        return f"inspected-{port}"

    results = await Scanner(timeout=1.0, inspector=inspector).scan("127.0.0.1", [open_port])
    assert results[0].inspection == f"inspected-{open_port}"


async def test_inspector_failure_is_contained(open_port):
    async def inspector(reader, writer, port):
        raise RuntimeError("boom")

    results = await Scanner(timeout=1.0, inspector=inspector).scan("127.0.0.1", [open_port])
    assert results[0].state is PortState.OPEN
    assert results[0].inspection is None


async def test_inspector_timeout_is_contained(open_port):
    async def inspector(reader, writer, port):
        await asyncio.sleep(30)

    scanner = Scanner(timeout=1.0, inspector=inspector, inspect_timeout=0.1)
    results = await scanner.scan("127.0.0.1", [open_port])
    assert results[0].state is PortState.OPEN
    assert results[0].inspection is None