import asyncio
import errno

import pytest

from tcp_scanner.connection import PortState, attempt_connection, classify_error, probe_port


async def test_open_port(open_port):
    result = await probe_port("127.0.0.1", open_port, 1.0)
    assert result.state is PortState.OPEN
    assert result.latency_ms is not None and result.latency_ms >= 0
    assert result.error is None


async def test_closed_port(free_port):
    result = await probe_port("127.0.0.1", free_port, 1.0)
    assert result.state is PortState.CLOSED
    assert "refused" in (result.error or "")


async def test_timeout_is_filtered(monkeypatch):
    async def hang(*args, **kwargs):
        await asyncio.sleep(10)

    monkeypatch.setattr(asyncio, "open_connection", hang)
    result = await probe_port("192.0.2.1", 80, 0.05)
    assert result.state is PortState.FILTERED
    assert result.error == "timed out"


async def test_attempt_connection_returns_closable_connection(open_port):
    result, conn = await attempt_connection("127.0.0.1", open_port, 1.0)
    assert result.state is PortState.OPEN and conn is not None
    await conn.close()
    await conn.close()  # idempotent


async def test_failed_attempt_returns_no_connection(free_port):
    _, conn = await attempt_connection("127.0.0.1", free_port, 1.0)
    assert conn is None


@pytest.mark.parametrize("port", [0, 65536, -1, "80", True])
async def test_invalid_port_rejected(port):
    with pytest.raises(ValueError):
        await attempt_connection("127.0.0.1", port, 1.0)


async def test_ipv6_loopback(start_server):
    async def handler(reader, writer):
        writer.close()

    try:
        port = await start_server(handler, "::1")
    except OSError:
        pytest.skip("IPv6 loopback not available")
    result = await probe_port("::1", port, 1.0)
    assert result.state is PortState.OPEN


@pytest.mark.parametrize(
    "exc, state",
    [
        (asyncio.TimeoutError(), PortState.FILTERED),
        (TimeoutError(), PortState.FILTERED),
        (ConnectionRefusedError(), PortState.CLOSED),
        (ConnectionResetError(), PortState.CLOSED),
        (OSError(errno.EHOSTUNREACH, "No route to host"), PortState.FILTERED),
        (OSError(errno.ENETUNREACH, "Network is unreachable"), PortState.FILTERED),
        (OSError(errno.EMFILE, "Too many open files"), PortState.FILTERED),
        (OSError(errno.ECONNREFUSED, "refused"), PortState.CLOSED),
        (OSError(9999, "weird"), PortState.FILTERED),
        (RuntimeError("boom"), PortState.FILTERED),
    ],
)
def test_classify_error(exc, state):
    classified, message = classify_error(exc)
    assert classified is state
    assert message