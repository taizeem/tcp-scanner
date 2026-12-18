import asyncio
import socket

import pytest
import pytest_asyncio


@pytest.fixture
def free_port() -> int:
    """A localhost TCP port with nothing listening on it."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest_asyncio.fixture
async def start_server():
    """Factory: await start_server(handler, host='127.0.0.1') -> port. Servers are closed after the test."""
    servers: list[asyncio.AbstractServer] = []

    async def _start(handler, host: str = "127.0.0.1") -> int:
        server = await asyncio.start_server(handler, host, 0)
        servers.append(server)
        return server.sockets[0].getsockname()[1]

    yield _start

    for server in servers:
        server.close()
    for server in servers:
        try:
            await asyncio.wait_for(server.wait_closed(), timeout=2)
        except asyncio.TimeoutError:
            pass


@pytest_asyncio.fixture
async def open_port(start_server) -> int:
    """A localhost port with a silent server that holds connections until the client closes."""

    async def handler(reader, writer):
        try:
            await reader.read()
        except OSError:
            pass
        finally:
            writer.close()

    return await start_server(handler)