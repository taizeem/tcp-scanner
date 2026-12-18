import pytest

from tcp_scanner.resolver import resolve_target
from tcp_scanner.safety import AuthorizationError, ensure_authorized, is_internal_address


@pytest.mark.parametrize(
    "addr",
    ["127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.0.1", "169.254.1.1", "::1", "fd00::1", "fe80::1", "100.64.0.1", "0.0.0.0", "::ffff:192.168.1.1"],
)
def test_internal_addresses_allowed(addr):
    ensure_authorized(resolve_target(addr))


@pytest.mark.parametrize("addr", ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "::ffff:8.8.8.8"])
def test_public_addresses_blocked_by_default(addr):
    with pytest.raises(AuthorizationError, match="--allow-public"):
        ensure_authorized(resolve_target(addr))


def test_public_allowed_with_confirmation():
    ensure_authorized(resolve_target("8.8.8.8"), allow_public=True)


def test_multicast_always_blocked():
    with pytest.raises(AuthorizationError):
        ensure_authorized(resolve_target("224.0.0.1"), allow_public=True)


def test_is_internal_address():
    assert is_internal_address(resolve_target("10.0.0.1").ip)
    assert not is_internal_address(resolve_target("8.8.4.4").ip)