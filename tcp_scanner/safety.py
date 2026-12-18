"""Restrictions that keep scanning to authorized, local or private targets by default."""

from __future__ import annotations

import ipaddress
import logging

from tcp_scanner.resolver import Target

log = logging.getLogger(__name__)

_CGNAT = ipaddress.ip_network("100.64.0.0/10")


class AuthorizationError(ValueError):
    """Raised when a scan target is not allowed without explicit confirmation."""


def _unmap(ip: ipaddress.IPv4Address | ipaddress.IPv6Address):
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_internal_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for loopback, private, link-local, unspecified and carrier-grade NAT addresses."""
    ip = _unmap(ip)
    if ip.version == 4 and ip in _CGNAT:
        return True
    return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified


def ensure_authorized(target: Target, allow_public: bool = False) -> None:
    """Refuse public or multicast targets unless the caller explicitly confirmed authorization."""
    ip = target.ip
    if _unmap(ip).is_multicast:
        raise AuthorizationError(f"refusing to scan multicast address {target.address}")
    if is_internal_address(ip):
        return
    if allow_public:
        log.warning("Scanning public address %s with explicit confirmation", target.address)
        return
    raise AuthorizationError(
        f"{target.address} is a public address. Scan only systems you own or are explicitly "
        "authorized to test; pass --allow-public to confirm authorization."
    )