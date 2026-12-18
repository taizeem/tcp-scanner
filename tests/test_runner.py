import pytest

from tcp_scanner.config import ScanConfig
from tcp_scanner.resolver import ResolutionError
from tcp_scanner.runner import run_scan
from tcp_scanner.safety import AuthorizationError


async def test_scan_localhost(open_port, free_port):
    config = ScanConfig(timeout=1.0, banner_timeout=0.3)
    result = await run_scan("127.0.0.1", [open_port, free_port], config)
    assert result.address == "127.0.0.1"
    assert (result.summary.open, result.summary.closed) == (1, 1)
    assert result.ports_requested == 2
    assert result.duration_seconds >= 0
    assert result.interrupted is False
    open_result = result.open_ports[0]
    assert open_result.port == open_port
    assert open_result.service == "unknown"


async def test_banners_disabled(open_port):
    result = await run_scan("127.0.0.1", [open_port], ScanConfig(timeout=1.0, grab_banners=False))
    assert result.open_ports[0].detection == "none"


async def test_public_target_is_refused_before_scanning():
    with pytest.raises(AuthorizationError):
        await run_scan("8.8.8.8", [80], ScanConfig())


async def test_invalid_target():
    with pytest.raises(ResolutionError):
        await run_scan("not a host", [80], ScanConfig())


async def test_invalid_ports_raise():
    with pytest.raises(ValueError):
        await run_scan("127.0.0.1", [0], ScanConfig())