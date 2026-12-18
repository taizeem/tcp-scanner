"""Target validation and DNS resolution for hostnames, IPv4 and IPv6."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass

from tcp_scanner.config import DNS_TIMEOUT

_LABEL = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)")


class ResolutionError(ValueError):
    """Raised when a target is invalid or cannot be resolved."""


@dataclass(frozen=True)
class Target:
    """A resolved scan target."""

    original: str
    address: str
    ip_version: int
    hostname: str | None = None

    @property
    def ip(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        return ipaddress.ip_address(self.address)


def parse_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return an IP address object if text is an IP literal (brackets allowed for IPv6), else None."""
    candidate = text.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def is_valid_hostname(name: str) -> bool:
    """Check RFC 1123 hostname syntax (ASCII form)."""
    if name.endswith("."):
        name = name[:-1]
    if not name or len(name) > 253:
        return False
    labels = name.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        return False
    # An all-numeric last label means a malformed IPv4 address, not a hostname.
    return not labels[-1].isdigit()


def _to_ascii(name: str) -> str:
    try:
        return name.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ResolutionError(f"invalid hostname: {name!r}") from exc


def validate_target(text: str) -> str:
    """Return 'ipv4', 'ipv6' or 'hostname' for a syntactically valid target; raise ResolutionError otherwise."""
    if not isinstance(text, str) or not text.strip():
        raise ResolutionError("target must not be empty")
    text = text.strip()
    ip = parse_ip(text)
    if ip is not None:
        return f"ipv{ip.version}"
    if not is_valid_hostname(_to_ascii(text)):
        raise ResolutionError(f"invalid hostname or IP address: {text!r}")
    return "hostname"


def resolve_target(host: str, *, prefer_ipv6: bool = False) -> Target:
    """Validate and resolve a target (blocking)."""
    validate_target(host)
    host = host.strip()

    ip = parse_ip(host)
    if ip is not None:
        return Target(original=host, address=str(ip), ip_version=ip.version)

    name = _to_ascii(host)
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ResolutionError(f"cannot resolve {host!r}: {exc.strerror or exc}") from exc
    except UnicodeError as exc:
        raise ResolutionError(f"invalid hostname: {host!r}") from exc

    v4 = [info[4][0] for info in infos if info[0] == socket.AF_INET]
    v6 = [info[4][0] for info in infos if info[0] == socket.AF_INET6]
    ordered = (v6 + v4) if prefer_ipv6 else (v4 + v6)
    if not ordered:
        raise ResolutionError(f"no usable address found for {host!r}")

    address = ordered[0]
    return Target(
        original=host,
        address=address,
        ip_version=6 if ":" in address else 4,
        hostname=name,
    )


async def resolve_target_async(
    host: str, *, prefer_ipv6: bool = False, dns_timeout: float = DNS_TIMEOUT
) -> Target:
    """Resolve a target without blocking the event loop, with a DNS timeout."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(resolve_target, host, prefer_ipv6=prefer_ipv6),
            timeout=dns_timeout,
        )
    except asyncio.TimeoutError as exc:
        raise ResolutionError(f"DNS resolution timed out for {host!r}") from exc